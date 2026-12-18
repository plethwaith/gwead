//! The WASI application ABI's two kinds of module, as Gwead hosts them.
//!
//! A module that exports `_start` is a command; any other module is a
//! reactor, which may export `_initialize`. Gwead calls a reactor's
//! `_initialize` once per instance, after instantiation and before any
//! other export, and refuses at registration the shapes the ABI rules
//! out: both exports, an `_initialize` that is not a `() -> ()`
//! function, and a command behind a `kind: "wasm"` step type impl,
//! whose `alloc` and `execute` the host calls one after another.

/// The export a reactor may have, called once after instantiation.
pub(crate) const INITIALIZE: &str = "_initialize";
/// The export that makes a module a command.
pub(crate) const START: &str = "_start";

/// The first ABI shape `module` gets wrong, as the text after
/// `Plugin '…' wasm_module '…': ` in the registration error.
/// `behind_wasm_impl` is whether a `kind: "wasm"` step type impl
/// names the module, which makes a `_start` export a refusal.
pub(crate) fn check_exports(
    module: &wasmtime::Module,
    behind_wasm_impl: bool,
) -> Result<(), String> {
    let initialize = module.get_export(INITIALIZE);
    let start = module.get_export(START);
    if initialize.is_some() && start.is_some() {
        return Err(format!(
            "exports both `{START}` and `{INITIALIZE}`; a module is a WASI command or a \
             reactor, not both"
        ));
    }
    if let Some(ty) = initialize {
        let nullary = matches!(&ty, wasmtime::ExternType::Func(f)
            if f.params().len() == 0 && f.results().len() == 0);
        if !nullary {
            return Err(format!(
                "its `{INITIALIZE}` export must be a function with no parameters and no results"
            ));
        }
    }
    if behind_wasm_impl && start.is_some() {
        return Err(format!(
            "exports `{START}`, so it is a WASI command, but a `kind: \"wasm\"` step type impl \
             needs a reactor: the host calls its `alloc` and `execute` exports after instantiation"
        ));
    }
    Ok(())
}

/// Call `instance`'s `_initialize`, if it exports one.
pub(crate) async fn initialize<T: Send>(
    store: &mut wasmtime::Store<T>,
    instance: &wasmtime::Instance,
) -> wasmtime::Result<()> {
    match instance.get_func(&mut *store, INITIALIZE) {
        None => Ok(()),
        Some(func) => {
            func.typed::<(), ()>(&*store)?
                .call_async(&mut *store, ())
                .await
        }
    }
}
