//! RFC 9457 problem+json error bodies (plan section 12).

use crate::api::json::{self, Json};

/// Builds a problem+json response body.
#[must_use]
pub fn problem(status: u16, title: &str, detail: &str, instance: &str) -> Vec<u8> {
    let value = Json::Object(vec![
        ("type".into(), Json::String("about:blank".into())),
        ("title".into(), Json::String(title.to_owned())),
        ("status".into(), Json::Number(f64::from(status))),
        ("detail".into(), Json::String(detail.to_owned())),
        ("instance".into(), Json::String(instance.to_owned())),
    ]);
    json::to_string(&value).into_bytes()
}
