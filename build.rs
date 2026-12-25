use std::path::PathBuf;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(varco_custom_ui)");
    println!("cargo:rerun-if-env-changed=VARCO_UI_DIR");
    let ui_dir = std::env::var_os("VARCO_UI_DIR")
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from);
    if let Some(dir) = &ui_dir {
        println!("cargo:rerun-if-changed={}", dir.display());
    }
    // Double-clicking the exe raises UAC; a virtual NIC needs administrator rights.
    if std::env::var("CARGO_CFG_WINDOWS").is_ok() {
        use embed_manifest::{embed_manifest, manifest::ExecutionLevel, new_manifest};
        let manifest =
            new_manifest("varco").requested_execution_level(ExecutionLevel::RequireAdministrator);
        embed_manifest(manifest).expect("embedding the Windows manifest");
        // The icon Explorer shows for the exe.
        match &ui_dir {
            Some(dir) => embed_resource::compile(
                dir.join("app.rc"),
                embed_resource::ParamsIncludeDirs([dir]),
            ),
            None => embed_resource::compile("assets/icon/varco.rc", embed_resource::NONE),
        }
        .manifest_optional()
        .expect("embedding the Windows icon");
    }
    #[cfg(feature = "gui")]
    {
        let config = slint_build::CompilerConfiguration::new();
        let (entry, config) = if let Some(dir) = ui_dir {
            println!("cargo:rustc-cfg=varco_custom_ui");
            (
                dir.join("app.slint"),
                config
                    .with_include_paths(vec!["assets/fonts".into()])
                    .with_style("fluent-dark".into()),
            )
        } else {
            (
                PathBuf::from("ui/app.slint"),
                config.with_style("fluent-light".into()),
            )
        };
        slint_build::compile_with_config(entry, config).expect("compiling the UI");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
