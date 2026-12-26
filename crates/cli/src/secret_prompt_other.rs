//! The hidden prompt where there is no Unix terminal. A paste of several lines is not found here.

use zeroize::Zeroizing;

/// Print `prompt` on the terminal and read one line from it without echo.
pub fn read(prompt: &str) -> std::io::Result<Option<Zeroizing<String>>> {
    rpassword::prompt_password(prompt).map(|line| Some(Zeroizing::new(line)))
}
