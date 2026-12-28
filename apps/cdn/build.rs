fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = "../../contracts/proto";
    println!("cargo:rerun-if-changed={dir}");
    println!("cargo:rerun-if-env-changed=PROTOC");
    let mut config = tonic_prost_build::Config::new();
    if std::env::var_os("PROTOC").is_none()
        && std::process::Command::new("protoc")
            .arg("--version")
            .output()
            .is_err()
    {
        println!("cargo:rerun-if-changed=../../tools/protoc-python");
        config.protoc_executable("../../tools/protoc-python");
    }
    tonic_prost_build::configure()
        .build_client(false)
        .compile_with_config(
            config,
            &[
                format!("{dir}/local.proto"),
                format!("{dir}/artifact.proto"),
            ],
            &[dir.to_owned()],
        )?;
    Ok(())
}
