{
  description = "Rust foundation for a libp2p-native packet-oriented mesh VPN";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
    }:
    let
      supportedSystems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
    in
    flake-utils.lib.eachSystem supportedSystems (
      system:
      let
        pkgs = import nixpkgs { inherit system; };
        lib = nixpkgs.lib;
        androidSupported = system == "x86_64-linux";
        android =
          if androidSupported then
            import ./nix/android.nix {
              inherit pkgs;
              androidSdkLicenseAccepted = true;
            }
          else
            null;
        androidLifecycleTrial =
          if androidSupported then
            import ./nix/android.nix {
              inherit pkgs;
              androidSdkLicenseAccepted = true;
              demandLifecycleTrial = true;
            }
          else
            null;
        rust = pkgs.rustc;
        cargo = pkgs.cargo;
        rustSource = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [
            ./Cargo.toml
            ./Cargo.lock
            ./vendor
            ./crates/p2p-vpn-android
            ./crates/p2p-vpn-android-e2e-fixture
            ./crates/p2p-vpn-browser/Cargo.toml
            ./crates/p2p-vpn-browser/examples
            ./crates/p2p-vpn-browser/src
            ./docs/developer/protocol/vectors.json
            ./examples/native_embedding.rs
            ./src
            (lib.fileset.fileFilter (file: file.hasExt "rs") ./tests)
          ];
        };
        package = pkgs.rustPlatform.buildRustPackage {
          pname = "libp2p-vpn";
          version = "0.1.0";
          src = rustSource;
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [ "--lib" ];
          nativeBuildInputs = [ pkgs.pkg-config ];
          nativeCheckInputs = lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.iproute2 ];
          RUST_MIN_STACK = "8388608";
          installPhase = ''
            runHook preInstall
            install -Dm644 target/${pkgs.stdenv.targetPlatform.rust.cargoShortTarget}/"$cargoBuildType"/libp2p_vpn.rlib \
              "$out/lib/libp2p_vpn.rlib"
            runHook postInstall
          '';
        };
        androidE2eFixture = pkgs.rustPlatform.buildRustPackage {
          pname = "p2p-vpn-android-e2e-fixture";
          version = "0.1.0";
          src = rustSource;
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [
            "--package"
            "p2p-vpn-android-e2e-fixture"
          ];
          cargoTestFlags = [
            "--package"
            "p2p-vpn-android-e2e-fixture"
          ];
          nativeBuildInputs = [ pkgs.pkg-config ];
          RUST_MIN_STACK = "8388608";
        };
        checkFast = pkgs.writeShellApplication {
          name = "p2p-vpn-check-fast";
          runtimeInputs = [
            cargo
            rust
            pkgs.clippy
            pkgs.rustfmt
            pkgs.pkg-config
            pkgs.stdenv.cc
          ];
          text = ''
            if [[ ! -f Cargo.toml || ! -d src ]]; then
              echo "p2p-vpn-check-fast must be run from the libp2p-vpn repository root" >&2
              exit 2
            fi

            export RUST_BACKTRACE="''${RUST_BACKTRACE:-1}"
            export RUST_MIN_STACK="''${RUST_MIN_STACK:-8388608}"
            cargo fmt -- --check
            cargo test
            cargo clippy --all-targets -- -D clippy::correctness -D clippy::suspicious -D clippy::perf
          '';
        };
        isolatedTestRunner = pkgs.writeShellScript "p2p-vpn-isolated-test-runner" ''
          set -euo pipefail
          ip link set lo up
          exec cargo test --offline --locked "$@"
        '';
        checkIsolated = pkgs.writeShellScriptBin "p2p-vpn-check-isolated" ''
          set -euo pipefail
          export PATH=${
            lib.makeBinPath [
              cargo
              rust
              pkgs.iproute2
              pkgs.pkg-config
              pkgs.stdenv.cc
              pkgs.util-linux
            ]
          }:"$PATH"
          if [[ ! -f Cargo.toml || ! -d src ]]; then
            echo "p2p-vpn-check-isolated must be run from the libp2p-vpn repository root" >&2
            exit 2
          fi
          export CARGO_BUILD_JOBS="''${CARGO_BUILD_JOBS:-2}"
          if [[ -z "''${CARGO_TARGET_DIR:-}" ]]; then
              export CARGO_TARGET_DIR="''${XDG_CACHE_HOME:-$HOME/.cache}/libp2p-vpn/target"
          fi
          export CARGO_INCREMENTAL=0
          export CARGO_PROFILE_DEV_DEBUG=0
          export CARGO_PROFILE_TEST_DEBUG=0
          export RUST_BACKTRACE="''${RUST_BACKTRACE:-1}"
          export RUST_MIN_STACK="''${RUST_MIN_STACK:-8388608}"
          if [[ "$#" -eq 0 ]]; then
            set -- --workspace --all-targets
          fi
          exec unshare --user --map-root-user --mount --net --pid --fork \
            --kill-child=SIGKILL --mount-proc -- ${isolatedTestRunner} "$@"
        '';
        androidBatteryPython = pkgs.python3.withPackages (ps: [ ps.protobuf ]);
        androidBatterySources = lib.fileset.toSource {
          root = ./scripts;
          fileset = lib.fileset.unions [
            ./scripts/android-battery-decode.py
            ./scripts/android-battery-decode.proto
            ./scripts/android-cellular-compare.py
          ];
        };
        androidBatteryDecoder = pkgs.writeShellApplication {
          name = "p2p-vpn-android-battery-decode";
          runtimeInputs = [
            androidBatteryPython
            pkgs.protobuf
          ];
          text = ''
            export PYTHONDONTWRITEBYTECODE=1
            exec python3 ${androidBatterySources}/android-battery-decode.py "$@"
          '';
        };
        androidBatteryDecoderTests =
          pkgs.runCommand "p2p-vpn-android-battery-decode-tests"
            {
              nativeBuildInputs = [
                androidBatteryPython
                pkgs.protobuf
              ];
            }
            ''
              export PYTHONDONTWRITEBYTECODE=1
              export P2P_VPN_BATTERY_DECODER=${androidBatterySources}/android-battery-decode.py
              python3 ${./tests/android-battery-decode.py}
              touch "$out"
            '';
        androidCellularCompare = pkgs.writeShellApplication {
          name = "p2p-vpn-android-cellular-compare";
          runtimeInputs = [
            androidBatteryPython
            pkgs.protobuf
          ];
          text = ''
            export PYTHONDONTWRITEBYTECODE=1
            exec python3 ${androidBatterySources}/android-cellular-compare.py "$@"
          '';
        };
        androidCellularCompareTests =
          pkgs.runCommand "p2p-vpn-android-cellular-compare-tests"
            {
              nativeBuildInputs = [
                androidBatteryPython
                pkgs.protobuf
                pkgs.ruff
              ];
            }
            ''
              export PYTHONDONTWRITEBYTECODE=1
              export P2P_VPN_CELLULAR_COMPARE=${androidBatterySources}/android-cellular-compare.py
              ruff check ${androidBatterySources}/android-cellular-compare.py ${./tests/android-cellular-compare.py}
              ruff format --check ${androidBatterySources}/android-cellular-compare.py ${./tests/android-cellular-compare.py}
              python3 ${./tests/android-cellular-compare.py}
              touch "$out"
            '';
      in
      {
        packages = {
          default = package;
          webrtc = package.overrideAttrs (_: {
            cargoBuildFeatures = [ "webrtc" ];
            cargoCheckFeatures = [ "webrtc" ];
          });
          demand-lifecycle-trial = package.overrideAttrs (_: {
            cargoBuildFeatures = [ "demand-lifecycle-trial" ];
            cargoCheckFeatures = [ "demand-lifecycle-trial" ];
          });
          check-fast = checkFast;
        }
        // lib.optionalAttrs (system == "x86_64-linux") {
          browser-sdk = import ./nix/browser-sdk.nix {
            inherit pkgs;
            src = lib.fileset.toSource {
              root = ./.;
              fileset = lib.fileset.unions [
                ./Cargo.toml
                ./Cargo.lock
                ./vendor
                ./src
                ./crates/p2p-vpn-android
                ./crates/p2p-vpn-android-e2e-fixture
                ./crates/p2p-vpn-browser/Cargo.toml
                ./crates/p2p-vpn-browser/src
                ./scripts/build-browser-sdk.sh
              ];
            };
            cargoLock.lockFile = ./Cargo.lock;
          };
        }
        // lib.optionalAttrs androidSupported {
          android-battery-decode = androidBatteryDecoder;
          android-cellular-compare = androidCellularCompare;
          android-native = android.androidNative;
          android-aar = android.androidAar;
          android-aar-demand-lifecycle-trial = androidLifecycleTrial.androidAar;
          android-native-arm64 = android.androidNativeArm64;
          android-native-x86_64 = android.androidNativeX86_64;
          android-rust-tests = android.androidRustTests;
          android-rust-tests-demand-lifecycle-trial = androidLifecycleTrial.androidRustTests;
          android-native-arm64-demand-lifecycle-trial = androidLifecycleTrial.androidNativeArm64;
          android-native-x86_64-demand-lifecycle-trial = androidLifecycleTrial.androidNativeX86_64;
          android-e2e-fixture = androidE2eFixture;
          android-e2e-fixture-demand-lifecycle-trial = androidE2eFixture.overrideAttrs (_: {
            cargoBuildFeatures = [ "demand-lifecycle-trial" ];
            cargoCheckFeatures = [ "demand-lifecycle-trial" ];
          });
          android-sdk = android.androidSdk;
        };

        apps = {
          check-fast = {
            type = "app";
            program = "${checkFast}/bin/p2p-vpn-check-fast";
            meta = {
              description = "Run formatter, tests, and clippy in the Nix tool environment";
            };
          };
        }
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          check-isolated = {
            type = "app";
            program = "${checkIsolated}/bin/p2p-vpn-check-isolated";
            meta = {
              description = "Run offline Rust tests in a quiet loopback-only network namespace";
            };
          };
        };

        checks = {
          package = package;
          demand-lifecycle-trial-packaging =
            let
              packages = self.packages.${system};
              trialFeatures = [ "demand-lifecycle-trial" ];
              androidSeparated =
                !androidSupported
                || (
                  android.androidNativeArm64.cargoBuildFeatures == [ ]
                  && androidLifecycleTrial.androidNativeArm64.cargoBuildFeatures == trialFeatures
                  && lib.hasInfix "--set=build.jobs=$NIX_BUILD_CORES" android.androidNativeArm64.rustCompiler.unwrapped.preConfigure
                  &&
                    android.androidNativeArm64.rustCompiler.outPath
                    == androidLifecycleTrial.androidNativeArm64.rustCompiler.outPath
                  && androidLifecycleTrial.androidRustTests.cargoCheckFeatures == trialFeatures
                  && !(lib.hasInfix "--features demand-lifecycle-trial" android.androidNativeX86_64.buildPhase)
                  && lib.hasInfix "--features demand-lifecycle-trial" androidLifecycleTrial.androidNativeX86_64.buildPhase
                  &&
                    android.androidAar.androidNative.outPath
                    != androidLifecycleTrial.androidAar.androidNative.outPath
                  && packages.android-e2e-fixture.cargoBuildFeatures == [ ]
                  && packages.android-e2e-fixture-demand-lifecycle-trial.cargoBuildFeatures == trialFeatures
                  && packages.android-e2e-fixture-demand-lifecycle-trial.cargoCheckFeatures == trialFeatures
                );
            in
            assert packages.default.cargoBuildFeatures == [ ];
            assert packages.default.cargoCheckFeatures == [ ];
            assert packages.demand-lifecycle-trial.cargoBuildFeatures == trialFeatures;
            assert packages.demand-lifecycle-trial.cargoCheckFeatures == trialFeatures;
            assert androidSeparated;
            pkgs.writeText "p2p-vpn-demand-lifecycle-trial-contract.json" (
              builtins.toJSON {
                default_features = packages.default.cargoBuildFeatures;
                trial_features = trialFeatures;
                android_builds_separated = androidSeparated;
                android_checked = androidSupported;
                validates_runtime_or_energy = false;
              }
            );
          rust-test-sources =
            pkgs.runCommand "p2p-vpn-rust-test-sources"
              {
                nativeBuildInputs = [
                  cargo
                  pkgs.jq
                  pkgs.diffutils
                ];
              }
              ''
                export CARGO_HOME="$TMPDIR/cargo-home"
                rust_targets() {
                  cargo metadata --offline --locked --no-deps --format-version 1 \
                    --manifest-path "$1/Cargo.toml" | jq -S \
                    '[.packages[] | {name, targets: ([.targets[] | {name, kind}] | sort_by(.name, .kind))}] | sort_by(.name)'
                }
                rust_targets ${self} > repository-targets.json
                rust_targets ${rustSource} > packaged-targets.json
                diff -u repository-targets.json packaged-targets.json
                diff -r ${self}/vendor ${rustSource}/vendor
                diff ${self}/docs/developer/protocol/vectors.json \
                  ${rustSource}/docs/developer/protocol/vectors.json
                ${lib.optionalString androidSupported ''
                  diff -r ${self}/vendor ${android.androidNativeArm64.src}/vendor
                  diff -r ${self}/vendor ${android.androidNativeX86_64.src}/vendor
                ''}
                touch "$out"
              '';
          clippy = pkgs.rustPlatform.buildRustPackage {
            pname = "p2p-vpn-clippy";
            version = "0.1.0";
            src = rustSource;
            cargoLock.lockFile = ./Cargo.lock;
            nativeBuildInputs = [
              pkgs.clippy
              pkgs.pkg-config
            ];
            buildPhase = ''
              runHook preBuild
              cargo clippy --jobs "$NIX_BUILD_CORES" --all-targets -- -D clippy::correctness -D clippy::suspicious -D clippy::perf
              runHook postBuild
            '';
            installPhase = ''
              runHook preInstall
              touch $out
              runHook postInstall
            '';
            doCheck = false;
          };
          fmt =
            pkgs.runCommand "p2p-vpn-fmt"
              {
                nativeBuildInputs = [
                  cargo
                  pkgs.rustfmt
                ];
              }
              ''
                cd ${self}
                cargo fmt --check
                touch $out
              '';
        }
        // lib.optionalAttrs androidSupported {
          android-battery-decode = androidBatteryDecoderTests;
          android-cellular-compare = androidCellularCompareTests;
          android = android.androidCheck;
          android-e2e-fixture = androidE2eFixture;
        };

        devShells = {
          default = pkgs.mkShell {
            packages = [
              cargo
              rust
              pkgs.clippy
              pkgs.rustfmt
              pkgs.rust-analyzer
              pkgs.pkg-config
              pkgs.jujutsu
              pkgs.jq
              pkgs.iproute2
              pkgs.iputils
              pkgs.procps
              pkgs.util-linux
            ] ++ lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.glibc.bin ];

            RUST_BACKTRACE = "1";
            RUST_MIN_STACK = "8388608";
          };
        }
        // lib.optionalAttrs androidSupported {
          android = android.androidDevShell;
        };
      }
    );
}
