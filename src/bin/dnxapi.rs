//! Thin scaffolding for the `dnxapi` REST API binary (plan section 6).

fn main() -> Result<(), dnxpro::api::ApiError> {
    dnxpro::api::run()
}
