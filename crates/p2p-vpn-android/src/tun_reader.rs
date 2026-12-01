use std::{
    fs::File,
    io::{self, Read as _, Write as _},
    os::fd::{AsRawFd as _, FromRawFd as _},
    sync::atomic::{AtomicBool, Ordering},
};

const POLL_FAILURE: libc::c_short = libc::POLLERR | libc::POLLHUP | libc::POLLNVAL;

pub(super) struct TunStop {
    stopped: AtomicBool,
    wake: File,
}

impl TunStop {
    pub(super) fn new() -> io::Result<Self> {
        // A successful eventfd call returns a new descriptor owned by the caller.
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            stopped: AtomicBool::new(false),
            wake: unsafe { File::from_raw_fd(fd) },
        })
    }

    pub(super) fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    pub(super) fn stop(&self) -> io::Result<()> {
        self.stopped.store(true, Ordering::Release);
        // Never drain the eventfd. Signal even if another caller has set the flag
        // but has not reached the write yet.
        match (&self.wake).write_all(&1_u64.to_ne_bytes()) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(()),
            result => result,
        }
    }

    pub(super) fn read_packet(&self, file: &mut File, buffer: &mut [u8]) -> io::Result<usize> {
        let mut descriptors = [
            libc::pollfd {
                fd: self.wake.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: file.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        loop {
            if self.is_stopped() {
                return Ok(0);
            }
            // Both descriptors are borrowed for the entire wait. The TUN file is
            // nonblocking, so stale readiness cannot strand the read below.
            if unsafe { libc::poll(descriptors.as_mut_ptr(), descriptors.len() as _, -1) } < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if self.is_stopped() || descriptors[0].revents & libc::POLLIN != 0 {
                return Ok(0);
            }
            if descriptors[0].revents & POLL_FAILURE != 0 {
                return Err(io::Error::other(
                    "Android TUN stop descriptor became unavailable",
                ));
            }
            if descriptors[1].revents & POLL_FAILURE != 0 {
                return Err(io::Error::other(
                    "Android TUN descriptor became unavailable",
                ));
            }
            if descriptors[1].revents & libc::POLLIN == 0 {
                continue;
            }
            match file.read(buffer) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) => {}
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Android TUN descriptor closed",
                    ));
                }
                result => return result,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::{fd::OwnedFd, unix::net::UnixDatagram},
        sync::{Arc, mpsc},
        thread,
        time::Duration,
    };

    const DEADLINE: Duration = Duration::from_secs(2);

    fn packet_pair() -> (File, UnixDatagram) {
        let (reader, peer) = UnixDatagram::pair().unwrap();
        reader.set_nonblocking(true).unwrap();
        (File::from(OwnedFd::from(reader)), peer)
    }

    fn start_reader(
        mut file: File,
        stop: Arc<TunStop>,
        reads: usize,
    ) -> (thread::JoinHandle<()>, mpsc::Receiver<io::Result<Vec<u8>>>) {
        let (start, started) = mpsc::channel();
        let (send, receive) = mpsc::channel();
        let worker = thread::spawn(move || {
            let mut buffer = [0; 64];
            start.send(()).unwrap();
            for _ in 0..reads {
                let packet = stop
                    .read_packet(&mut file, &mut buffer)
                    .map(|len| buffer[..len].to_vec());
                send.send(packet).unwrap();
            }
        });
        started.recv_timeout(DEADLINE).unwrap();
        (worker, receive)
    }

    #[test]
    fn first_packet_wakes_idle_reader_and_preserves_boundaries() {
        let (file, peer) = packet_pair();
        let stop = Arc::new(TunStop::new().unwrap());
        let (worker, packets) = start_reader(file, stop, 2);
        assert!(matches!(
            packets.recv_timeout(Duration::from_millis(350)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        peer.send(b"first packet").unwrap();
        assert_eq!(
            packets.recv_timeout(DEADLINE).unwrap().unwrap(),
            b"first packet"
        );
        peer.send(b"second").unwrap();
        assert_eq!(packets.recv_timeout(DEADLINE).unwrap().unwrap(), b"second");
        worker.join().unwrap();
    }

    #[test]
    fn stop_before_wait_needs_no_packet_and_takes_priority_over_data() {
        for packet_pending in [false, true] {
            let (file, peer) = packet_pair();
            let mut probe = file.try_clone().unwrap();
            if packet_pending {
                peer.send(b"queued").unwrap();
            }
            let stop = Arc::new(TunStop::new().unwrap());
            stop.stop().unwrap();
            stop.stop().unwrap();
            let (worker, packets) = start_reader(file, stop, 2);
            for _ in 0..2 {
                assert!(packets.recv_timeout(DEADLINE).unwrap().unwrap().is_empty());
            }
            worker.join().unwrap();
            if packet_pending {
                let mut packet = [0; 16];
                let len = probe.read(&mut packet).unwrap();
                assert_eq!(&packet[..len], b"queued");
            }
        }
    }

    #[test]
    fn stop_joins_idle_reader_and_replacement_reads_packets() {
        let (old_file, old_peer) = packet_pair();
        let old_stop = Arc::new(TunStop::new().unwrap());
        let (old_worker, old_packets) = start_reader(old_file, Arc::clone(&old_stop), 1);
        assert!(matches!(
            old_packets.recv_timeout(Duration::from_millis(50)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        old_stop.stop().unwrap();
        assert!(
            old_packets
                .recv_timeout(DEADLINE)
                .unwrap()
                .unwrap()
                .is_empty()
        );
        old_worker.join().unwrap();
        assert_eq!(Arc::strong_count(&old_stop), 1);
        assert!(old_peer.send(b"reader gone").is_err());
        drop(old_stop);

        let (new_file, new_peer) = packet_pair();
        let new_stop = Arc::new(TunStop::new().unwrap());
        let (new_worker, new_packets) = start_reader(new_file, new_stop, 1);
        new_peer.send(b"replacement").unwrap();
        assert_eq!(
            new_packets.recv_timeout(DEADLINE).unwrap().unwrap(),
            b"replacement"
        );
        new_worker.join().unwrap();
    }
}
