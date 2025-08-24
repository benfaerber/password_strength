use std::env;
use std::io::{self, Write};

#[derive(Debug, Clone)]
enum StrengthLevel {
    VeryWeak,
    Weak,
    Fair,
    Good,
    Strong,
    VeryStrong,
}

impl StrengthLevel {
    fn as_str(&self) -> &str {
        match self {
            StrengthLevel::VeryWeak => "Very Weak",
            StrengthLevel::Weak => "Weak",
            StrengthLevel::Fair => "Fair",
            StrengthLevel::Good => "Good",
            StrengthLevel::Strong => "Strong",
            StrengthLevel::VeryStrong => "Very Strong",
        }
    }

    fn color_code(&self) -> &str {
        match self {
            StrengthLevel::VeryWeak => "\x1b[31m", // Red
            StrengthLevel::Weak => "\x1b[91m",     // Light Red
            StrengthLevel::Fair => "\x1b[33m",     // Yellow
            StrengthLevel::Good => "\x1b[93m",     // Light Yellow
            StrengthLevel::Strong => "\x1b[32m",   // Green
            StrengthLevel::VeryStrong => "\x1b[92m", // Light Green
        }
    }
}

struct PasswordStrength {
    score: u32,
    level: StrengthLevel,
    feedback: Vec<String>,
    crack_time: CrackTime,
}

fn calculate_crack_time(password: &str) -> CrackTime {
    let length = password.len() as f64;
    
    // Calculate character set size
    let has_lowercase = password.chars().any(|c| c.is_lowercase());
    let has_uppercase = password.chars().any(|c| c.is_uppercase());
    let has_digits = password.chars().any(|c| c.is_numeric());
    let has_special = password.chars().any(|c| !c.is_alphanumeric());
    
    let mut charset_size = 0;
    if has_lowercase { charset_size += 26; }
    if has_uppercase { charset_size += 26; }
    if has_digits { charset_size += 10; }
    if has_special { charset_size += 32; } // Common special characters
    
    // If no character types detected, assume basic lowercase
    if charset_size == 0 { charset_size = 26; }
    
    // Calculate total possible combinations
    let total_combinations = (charset_size as f64).powf(length);
    
    // Assume attacker finds password on average halfway through search space
    let average_combinations = total_combinations / 2.0;
    
    // Modern GPU can do about 100 billion SHA-256 hashes per second
    // For online attacks, assume 1000 attempts per second (rate limiting)
    // For offline attacks, assume 100 billion per second
    let offline_attempts_per_second = 100_000_000_000.0; // 100 billion
    
    // Calculate time in seconds for offline attack
    let seconds = average_combinations / offline_attempts_per_second;
    
    let display = format_time(seconds);
    
    CrackTime { seconds, display }
}

fn format_time(seconds: f64) -> String {
    if seconds < 1.0 {
        "Instantly".to_string()
    } else if seconds < 60.0 {
        format!("{:.1} seconds", seconds)
    } else if seconds < 3600.0 {
        format!("{:.1} minutes", seconds / 60.0)
    } else if seconds < 86400.0 {
        format!("{:.1} hours", seconds / 3600.0)
    } else if seconds < 31536000.0 {
        format!("{:.1} days", seconds / 86400.0)
    } else if seconds < 31536000000.0 {
        format!("{:.1} years", seconds / 31536000.0)
    } else if seconds < 31536000000000.0 {
        format!("{:.0} thousand years", seconds / 31536000.0 / 1000.0)
    } else if seconds < 31536000000000000.0 {
        format!("{:.0} million years", seconds / 31536000.0 / 1000000.0)
    } else if seconds < 31536000000000000000.0 {
        format!("{:.0} billion years", seconds / 31536000.0 / 1000000000.0)
    } else {
        format!("{:.2e} years", seconds / 31536000.0)
    }
}

fn check_password_strength(password: &str) -> PasswordStrength {
    let mut score = 0u32;
    let mut feedback = Vec::new();

    // Length scoring
    let length = password.len();
    match length {
        0..=4 => {
            feedback.push("Password is too short (minimum 8 characters recommended)".to_string());
        }
        5..=7 => {
            score += 10;
            feedback.push("Password is short (8+ characters recommended)".to_string());
        }
        8..=11 => {
            score += 25;
            feedback.push("Good length".to_string());
        }
        12..=15 => {
            score += 35;
            feedback.push("Great length".to_string());
        }
        _ => {
            score += 40;
            feedback.push("Excellent length".to_string());
        }
    }

    // Character variety checks
    let has_lowercase = password.chars().any(|c| c.is_lowercase());
    let has_uppercase = password.chars().any(|c| c.is_uppercase());
    let has_digits = password.chars().any(|c| c.is_numeric());
    let has_special = password.chars().any(|c| !c.is_alphanumeric());

    let mut char_types = 0;
    if has_lowercase {
        score += 10;
        char_types += 1;
        feedback.push("Contains lowercase letters".to_string());
    } else {
        feedback.push("Missing lowercase letters".to_string());
    }

    if has_uppercase {
        score += 10;
        char_types += 1;
        feedback.push("Contains uppercase letters".to_string());
    } else {
        feedback.push("Missing uppercase letters".to_string());
    }

    if has_digits {
        score += 10;
        char_types += 1;
        feedback.push("Contains numbers".to_string());
    } else {
        feedback.push("Missing numbers".to_string());
    }

    if has_special {
        score += 15;
        char_types += 1;
        feedback.push("Contains special characters".to_string());
    } else {
        feedback.push("Missing special characters".to_string());
    }

    // Bonus for character variety
    if char_types >= 3 {
        score += 10;
        feedback.push("Good character variety".to_string());
    }
    if char_types == 4 {
        score += 10;
        feedback.push("Excellent character variety".to_string());
    }

    // Check for common patterns
    if password.to_lowercase().contains("password") {
        score = score.saturating_sub(20);
        feedback.push("Avoid using 'password' in your password".to_string());
    }

    if password.chars().collect::<Vec<_>>().windows(3).any(|w| {
        w[0] as u8 + 1 == w[1] as u8 && w[1] as u8 + 1 == w[2] as u8
    }) {
        score = score.saturating_sub(10);
        feedback.push("Avoid sequential characters (abc, 123)".to_string());
    }

    // Check for repeated characters
    let mut char_counts = std::collections::HashMap::new();
    for c in password.chars() {
        *char_counts.entry(c).or_insert(0) += 1;
    }
    let max_repeats = char_counts.values().max().unwrap_or(&0);
    if *max_repeats > length / 3 {
        score = score.saturating_sub(15);
        feedback.push("Too many repeated characters".to_string());
    }

    // Calculate crack time
    let crack_time = calculate_crack_time(password);

    // Determine strength level
    let level = match score {
        0..=20 => StrengthLevel::VeryWeak,
        21..=40 => StrengthLevel::Weak,
        41..=60 => StrengthLevel::Fair,
        61..=80 => StrengthLevel::Good,
        81..=95 => StrengthLevel::Strong,
        _ => StrengthLevel::VeryStrong,
    };

    PasswordStrength { score, level, feedback, crack_time }
}

fn print_strength_bar(score: u32, level: &StrengthLevel) {
    let bar_length = 20;
    let filled_length = (score * bar_length / 100).min(bar_length);
    
    print!("{}", level.color_code());
    print!("[");
    for i in 0..bar_length {
        if i < filled_length {
            print!("█");
        } else {
            print!("░");
        }
    }
    print!("] {}% - {}", score, level.as_str());
    print!("\x1b[0m"); // Reset color
    println!();
}

fn print_usage() {
    println!("Password Strength Checker");
    println!("Usage:");
    println!("  {} <password>          - Check a password directly", env::args().next().unwrap_or_else(|| "password-checker".to_string()));
    println!("  {} --interactive       - Interactive mode", env::args().next().unwrap_or_else(|| "password-checker".to_string()));
    println!("  {} --help             - Show this help", env::args().next().unwrap_or_else(|| "password-checker".to_string()));
}

fn interactive_mode() {
    println!("Password Strength Checker - Interactive Mode");
    println!("Type 'quit' to exit\n");

    loop {
        print!("Enter password to check: ");
        io::stdout().flush().unwrap();

        let mut input = String::new();
        match io::stdin().read_line(&mut input) {
            Ok(_) => {
                let password = input.trim();
                
                if password.is_empty() {
                    continue;
                }
                
                if password.to_lowercase() == "quit" {
                    println!("Goodbye!");
                    break;
                }

                let strength = check_password_strength(password);
                
                println!("\n--- Password Strength Analysis ---");
                print_strength_bar(strength.score, &strength.level);
                println!("Time to crack (offline): {}", strength.crack_time.display);
                println!("\nFeedback:");
                for (i, feedback) in strength.feedback.iter().enumerate() {
                    println!("  {}. {}", i + 1, feedback);
                }
                println!();
            }
            Err(error) => {
                eprintln!("Error reading input: {}", error);
                break;
            }
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();

    match args.len() {
        1 => {
            print_usage();
        }
        2 => match args[1].as_str() {
            "--help" | "-h" => {
                print_usage();
            }
            "--interactive" | "-i" => {
                interactive_mode();
            }
            password => {
                let strength = check_password_strength(password);
                
                println!("--- Password Strength Analysis ---");
                print_strength_bar(strength.score, &strength.level);
                println!("Time to crack (offline): {}", strength.crack_time.display);
                println!("\nFeedback:");
                for (i, feedback) in strength.feedback.iter().enumerate() {
                    println!("  {}. {}", i + 1, feedback);
                }
            }
        }
        _ => {
            eprintln!("Error: Too many arguments");
            print_usage();
        }
    }
}
