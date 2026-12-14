//! Thin scaffolding for the `dnxtool` CLI binary (plan section 6).

fn main() -> Result<(), dnxpro::tool::ToolError> {
    dnxpro::tool::run()
}
