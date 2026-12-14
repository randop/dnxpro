//! Thin scaffolding for the `dnxpro` DNS server binary (plan section 6).

fn main() -> Result<(), dnxpro::core::CoreError> {
    dnxpro::core::run()
}
