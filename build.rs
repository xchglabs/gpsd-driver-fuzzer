use std::env;
use std::process::Command;
use std::fs;
use std::path::Path;
use std::path::PathBuf;

// Recursively walk dir for .a files and copy them to out_dir
fn copy_static_libs(dir: &Path, out_dir: &Path) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            copy_static_libs(&path, out_dir)?;
        } else if path.extension().map_or(false, |ext| ext == "a") {
            let file_name = path.file_name().unwrap();
            let dest = out_dir.join(file_name);
            println!("cargo:warning=Copying {:?} -> {:?}", path, dest);
            fs::copy(&path, &dest)?;
        }
    }
    Ok(())
}

fn main() -> std::io::Result<()> {
    println!("cargo:rerun-if-env-changed=GPSD_DIR");
    println!("cargo:rerun-if-changed=src/fuzz_harness.c");
    println!("cargo:rerun-if-changed=src/fuzz_harness.h");

    match env::var("GPSD_DIR") {
        Ok(gpsd_dir) => {
            // Detect build profile (debug or release)
            let gpsd_dir = PathBuf::from(&gpsd_dir);
            let profile = std::env::var("PROFILE").unwrap_or_else(|_| "debug".to_string());
            let out_dir_path = format!("target/{}", profile);
            let out_dir = Path::new(&out_dir_path);

            // Check if .a files already exist in target/debug
            let mut has_static_libs = false;
            if out_dir.exists() {
                for entry in fs::read_dir(out_dir)? {
                    let entry = entry?;
                    let path = entry.path();
                    if path.extension().map_or(false, |ext| ext == "a") {
                        has_static_libs = true;
                        println!("cargo:warning=Found existing static library: {:?}", path);
                        break;
                    }
                }
            }

            // Only build if we don't have static libraries
            if !has_static_libs {
                println!("cargo:warning=No static libraries found, building with SCons...");

                // Clean first
                let clean_status = Command::new("scons")
                    .current_dir(&gpsd_dir)
                    .arg("-c")
                    .status()
                    .expect("Failed to run scons -c");
                assert!(clean_status.success(), "scons clean failed!");

                let build_status: std::process::ExitStatus = Command::new("scons")
                    .current_dir(&gpsd_dir)
                    .env("CC", "clang")
                    .env("CXX", "clang++")
                    .env("CFLAGS", "-fsanitize-coverage=trace-pc-guard -fsanitize=address -g -O2")
                    .env("CXXFLAGS", "-fsanitize-coverage=trace-pc-guard -fsanitize=address -g -O2")
                    .env("LINKFLAGS", "-fsanitize=address -g -O2")
                    .args(&["shared=false", "dbus_export=false", "dbus=no", "shm=no"])
                    .status()
                    .expect("Failed to run scons");
                assert!(build_status.success(), "scons build failed!");

                // Copy the newly built static libs
                copy_static_libs(&gpsd_dir, out_dir)?;
            } else {
                println!("cargo:warning=Using existing static libraries, skipping SCons build");
            }

            // Compile the C harness shim
            println!("cargo:warning=Compiling fuzz_harness.c...");
            cc::Build::new()
                .file("src/fuzz_harness.c")
                .compiler("clang")
                .include(gpsd_dir.join("include"))
                .include(gpsd_dir.join("buildtmp/include")) // for generated headers like gpsd_config.h
                .include(&gpsd_dir)
                .flag("-fsanitize-coverage=trace-pc-guard")
                .flag("-fsanitize=address")
                .flag("-g")
                .flag("-O2")
                .flag("-fPIC")
                // Link against the GPSD static libraries
                .flag(&format!("-L{}", out_dir.display()))
                .compile("fuzz_harness");

            // Tell Cargo where to find the libraries
            println!("cargo:rustc-link-search=native={}", out_dir.display());

            // Link the fuzz harness first
            println!("cargo:rustc-link-lib=static=fuzz_harness");

            // Link the static libraries using the correct profile directory
            println!("cargo:rustc-link-lib=static=gpsd");
            println!("cargo:rustc-link-lib=static=gps_static");

            // Link system libraries AFTER the static libraries
            println!("cargo:rustc-link-arg=-lm");          // math library
            println!("cargo:rustc-link-arg=-lpthread");    // pthread library
            println!("cargo:rustc-link-arg=-lc");          // C library

            // Add AddressSanitizer runtime
            println!("cargo:rustc-link-lib=asan");         // AddressSanitizer runtime

            Ok(())
        }

        Err(e) => {
            println!("cargo:warning=GPSD_DIR not set: {e}");
            println!("cargo:warning=GPSD path must be set as environment variable ($GPSD_DIR) in order to run GPSD fuzzer, see documentation for details");
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "GPSD_DIR not set"))
        }
    }
}