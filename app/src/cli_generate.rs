//! `vaultkeeper generate`: a password or passphrase on stdout, made in this process. It needs
//! neither the app nor CLI access. The defaults are the generator's own, not the options last
//! used in the app, so a script's output never changes with the generator window.

use std::io::{self, IsTerminal as _, Write as _};

use vk_gen::generator::{
    PassphraseOptions, PasswordOptions, generate_passphrase, generate_password,
};

use crate::{
    cli::USAGE,
    cli_exit::{self, failure},
};

#[derive(Debug, PartialEq, Eq)]
enum Generate {
    Password(PasswordOptions),
    Passphrase(PassphraseOptions),
    Help,
}

/// `args` are the words after `generate`.
///
/// # Errors
/// On an unknown or invalid option.
pub fn run(args: &[String]) -> anyhow::Result<()> {
    let secret = match parse(args)? {
        Generate::Help => {
            writeln!(io::stdout(), "{USAGE}")?;
            return Ok(());
        }
        Generate::Password(options) => generate_password(&options),
        Generate::Passphrase(options) => generate_passphrase(&options),
    }
    .map_err(|error| usage(error.to_string()))?;
    let mut stdout = io::stdout().lock();
    stdout.write_all(secret.as_bytes())?;
    // A pipe gets the value alone, as `get` writes it; a terminal also gets the line break.
    if io::stdout().is_terminal() {
        stdout.write_all(b"\n")?;
    }
    stdout.flush()?;
    Ok(())
}

fn parse(args: &[String]) -> anyhow::Result<Generate> {
    let mut password = PasswordOptions::default();
    let mut passphrase = PassphraseOptions::default();
    let mut passphrase_mode = false;
    let mut password_option = None;
    let mut passphrase_option = None;
    let mut min_numbers_given = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        // Taken as given, so a separator may start with `-`.
        let mut value = || {
            args.next()
                .ok_or_else(|| usage(format!("{arg} needs a value. See vaultkeeper --help.")))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Generate::Help),
            "--passphrase" => passphrase_mode = true,
            "--length" => password.length = number(arg, value()?)?,
            "--no-uppercase" => password.uppercase = false,
            "--no-lowercase" => password.lowercase = false,
            "--no-numbers" => password.numbers = false,
            "--special" => password.special = true,
            "--min-numbers" => {
                password.min_numbers = number(arg, value()?)?;
                min_numbers_given = true;
            }
            "--min-special" => {
                password.min_special = number(arg, value()?)?;
                password.special = true;
            }
            "--avoid-ambiguous" => password.avoid_ambiguous = true,
            "--words" => passphrase.words = number(arg, value()?)?,
            "--separator" => value()?.clone_into(&mut passphrase.separator),
            "--capitalize" => passphrase.capitalize = true,
            "--include-number" => passphrase.include_number = true,
            other => {
                return Err(usage(format!(
                    "Unknown generate option {other}. See vaultkeeper --help."
                )));
            }
        }
        let is_passphrase_option = matches!(
            arg.as_str(),
            "--words" | "--separator" | "--capitalize" | "--include-number"
        );
        if is_passphrase_option {
            passphrase_option.get_or_insert(arg);
        } else if arg != "--passphrase" {
            password_option.get_or_insert(arg);
        }
    }
    if !password.numbers {
        if min_numbers_given {
            return Err(usage("--min-numbers needs numbers; drop --no-numbers."));
        }
        // The default minimum of one digit means nothing without digits.
        password.min_numbers = 0;
    }
    match (passphrase_mode, password_option, passphrase_option) {
        (true, Some(option), _) => Err(usage(format!(
            "{option} is a password option and cannot be combined with --passphrase."
        ))),
        (false, _, Some(option)) => Err(usage(format!("{option} needs --passphrase."))),
        (true, None, _) => Ok(Generate::Passphrase(passphrase)),
        (false, _, None) => Ok(Generate::Password(password)),
    }
}

fn number(option: &str, value: &str) -> anyhow::Result<u8> {
    value
        .parse()
        .map_err(|_| usage(format!("{option} needs a whole number, not {value:?}.")))
}

fn usage(message: impl Into<String>) -> anyhow::Error {
    failure(cli_exit::USAGE, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(args: &[&str]) -> anyhow::Result<Generate> {
        parse(&args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>())
    }

    fn usage_error(args: &[&str]) -> bool {
        parsed(args).is_err_and(|error| cli_exit::code_of(&error) == cli_exit::USAGE)
    }

    #[test]
    fn defaults_are_the_generator_s_own() {
        assert_eq!(
            parsed(&[]).expect("parse"),
            Generate::Password(PasswordOptions::default())
        );
        assert_eq!(
            parsed(&["--passphrase"]).expect("parse"),
            Generate::Passphrase(PassphraseOptions::default())
        );
    }

    #[test]
    fn options_fill_the_password_and_the_passphrase() {
        let Generate::Password(password) = parsed(&[
            "--length",
            "24",
            "--no-uppercase",
            "--min-special",
            "2",
            "--avoid-ambiguous",
        ])
        .expect("parse") else {
            panic!("a password");
        };
        assert_eq!(password.length, 24);
        assert!(!password.uppercase && password.special && password.avoid_ambiguous);
        assert_eq!(password.min_special, 2);

        let Generate::Passphrase(passphrase) = parsed(&[
            "--passphrase",
            "--words",
            "4",
            "--separator",
            "-",
            "--capitalize",
        ])
        .expect("parse") else {
            panic!("a passphrase");
        };
        assert_eq!(passphrase.words, 4);
        assert_eq!(passphrase.separator, "-");
        assert!(passphrase.capitalize && !passphrase.include_number);
    }

    #[test]
    fn no_numbers_drops_the_default_minimum_but_not_an_asked_one() {
        let Generate::Password(password) = parsed(&["--no-numbers"]).expect("parse") else {
            panic!("a password");
        };
        assert!(!password.numbers);
        assert_eq!(password.min_numbers, 0);
        assert!(generate_password(&password).is_ok());
        assert!(usage_error(&["--no-numbers", "--min-numbers", "2"]));
    }

    #[test]
    fn mixed_unknown_or_bad_options_are_usage_errors() {
        for bad in [
            &["--passphrase", "--length", "20"][..],
            &["--words", "5"],
            &["--length"],
            &["--length", "many"],
            &["--length", "999"],
            &["--color"],
        ] {
            assert!(usage_error(bad), "{bad:?}");
        }
    }

    #[test]
    fn out_of_range_values_are_refused_by_the_generator() {
        let Generate::Password(password) = parsed(&["--length", "4"]).expect("parse") else {
            panic!("a password");
        };
        assert!(generate_password(&password).is_err());
    }

    #[test]
    fn help_wins() {
        assert_eq!(
            parsed(&["--length", "20", "--help"]).expect("parse"),
            Generate::Help
        );
    }
}
