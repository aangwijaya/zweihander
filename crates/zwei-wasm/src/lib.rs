//! Web build of Zweihander (M6W, ADR 0011): Area Code in a browser tab.
//!
//! The logic lives in [`api`] as plain Rust over JSON text and is tested
//! natively. This file only wraps it for `wasm-bindgen`: each error is
//! thrown as a string holding [`api::ApiError::to_json`]
//! (`{"error": "use_cli" | "bad_input" | "scan", "message": …}`).
//! Nothing here reads a filesystem or reaches the network.

#![forbid(unsafe_code)]

pub mod api;
pub mod jwt;
pub mod zip;

use wasm_bindgen::prelude::*;

fn js_err(e: api::ApiError) -> JsValue {
    JsValue::from_str(&e.to_json())
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = Date, js_name = now)]
    fn date_now() -> f64;
}

/// Unix seconds from `Date.now()`; `SystemTime` panics on wasm32.
#[cfg(target_arch = "wasm32")]
pub(crate) fn date_now_secs() -> u64 {
    let secs = date_now() / 1000.0;
    if secs.is_finite() && secs > 0.0 {
        secs as u64
    } else {
        0
    }
}

/// See [`api::select`].
#[wasm_bindgen]
pub fn select(listing_json: &str, ignores_json: &str, gitmodules: &str) -> Result<String, JsValue> {
    api::select(listing_json, ignores_json, gitmodules).map_err(js_err)
}

/// See [`api::Scanner`].
#[wasm_bindgen]
pub struct Scanner(api::Scanner);

#[wasm_bindgen]
impl Scanner {
    /// See [`api::Scanner::new`].
    #[wasm_bindgen(constructor)]
    pub fn new(lang: &str) -> Result<Scanner, JsValue> {
        api::Scanner::new(lang).map(Scanner).map_err(js_err)
    }

    /// See [`api::Scanner::add_file`].
    pub fn add_file(&mut self, path: &str, bytes: &[u8]) -> Result<(), JsValue> {
        self.0.add_file(path, bytes).map_err(js_err)
    }

    /// See [`api::Scanner::add_context`].
    pub fn add_context(&mut self, bytes: &[u8]) -> Result<(), JsValue> {
        self.0.add_context(bytes).map_err(js_err)
    }

    /// See [`api::Scanner::refuse_context`].
    pub fn refuse_context(&mut self, reason: &str) -> Result<(), JsValue> {
        self.0.refuse_context(reason).map_err(js_err)
    }

    /// See [`api::Scanner::add_zip`].
    pub fn add_zip(&mut self, bytes: &[u8]) -> Result<(), JsValue> {
        self.0.add_zip(bytes).map_err(js_err)
    }

    /// See [`api::Scanner::add_nested_repo`].
    pub fn add_nested_repo(&mut self, path: &str) -> Result<(), JsValue> {
        self.0.add_nested_repo(path).map_err(js_err)
    }

    /// See [`api::Scanner::add_unreadable_file`].
    pub fn add_unreadable_file(&mut self, path: &str) -> Result<(), JsValue> {
        self.0.add_unreadable_file(path).map_err(js_err)
    }

    /// See [`api::Scanner::add_left_out_file`].
    pub fn add_left_out_file(
        &mut self,
        path: &str,
        size: f64,
        bytes: &[u8],
    ) -> Result<(), JsValue> {
        let size = if size.is_finite() && size > 0.0 {
            size as u64
        } else {
            0
        };
        self.0.add_left_out_file(path, size, bytes).map_err(js_err)
    }

    /// See [`api::Scanner::add_large_file`].
    pub fn add_large_file(&mut self, path: &str, head: &[u8]) -> Result<(), JsValue> {
        self.0.add_large_file(path, head).map_err(js_err)
    }

    /// See [`api::Scanner::add_unread_file`].
    pub fn add_unread_file(&mut self, path: &str) -> Result<(), JsValue> {
        self.0.add_unread_file(path).map_err(js_err)
    }

    /// See [`api::Scanner::set_depth_limit`].
    pub fn set_depth_limit(&mut self) {
        self.0.set_depth_limit();
    }

    /// See [`api::Scanner::set_git_root`].
    pub fn set_git_root(&mut self) {
        self.0.set_git_root();
    }

    /// See [`api::Scanner::finish`].
    pub fn finish(self) -> Result<String, JsValue> {
        self.0.finish().map_err(js_err)
    }
}

/// See [`api::summary`].
#[wasm_bindgen]
pub fn summary(report_json: &str) -> Result<String, JsValue> {
    api::summary(report_json).map_err(js_err)
}

/// See [`api::markdown`].
#[wasm_bindgen]
pub fn markdown(report_json: &str, lang: &str) -> Result<String, JsValue> {
    api::markdown(report_json, lang).map_err(js_err)
}

/// See [`api::relabel`].
#[wasm_bindgen]
pub fn relabel(report_json: &str, lang: &str) -> Result<String, JsValue> {
    api::relabel(report_json, lang).map_err(js_err)
}

/// See [`api::coverage`].
#[wasm_bindgen]
pub fn coverage(report_json: &str, lang: &str) -> Result<String, JsValue> {
    api::coverage(report_json, lang).map_err(js_err)
}

/// See [`api::paste`].
#[wasm_bindgen]
pub fn paste(kind: &str, text: &str, lang: &str) -> Result<String, JsValue> {
    api::paste(kind, text, lang).map_err(js_err)
}

/// See [`jwt::inspect`]; `now` is Unix seconds (from `Date.now() / 1000`).
#[wasm_bindgen]
pub fn jwt_inspect(text: &str, now: f64) -> Result<String, JsValue> {
    let now = if now.is_finite() && now > 0.0 {
        now as u64
    } else {
        0
    };
    jwt::inspect(text, now).map_err(js_err)
}
