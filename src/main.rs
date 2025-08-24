use clap::{Arg, Command};
use std::io::{self, Write};
use zxcvbn::{time_estimates::CrackTimeSeconds, zxcvbn};

fn main() {
    let matches = Command::new("passcheck")
        .version("1.0.0")
        .about("Password strength estimation tool using zxcvbn")
        .arg(
            Arg::new("password")
                .short('p')
                .long("password")
                .value_name("PASSWORD")
                .help("Password to evaluate")
        )
        .arg(
            Arg::new("user-inputs")
                .short('u')
                .long("user-inputs")
                .value_name("INPUTS")
                .help("Comma-separated user inputs (name, email, etc.)")
                .value_delimiter(',')
                .action(clap::ArgAction::Append)
        )
        .arg(
            Arg::new("interactive")
                .short('i')
                .long("interactive")
                .help("Run in interactive mode")
                .action(clap::ArgAction::SetTrue)
        )
        .arg(
            Arg::new("verbose")
                .short('v')
                .long("verbose")
                .help("Show detailed analysis")
                .action(clap::ArgAction::SetTrue)
        )
        .get_matches();

    if matches.get_flag("interactive") {
        run_interactive_mode();
    } else if let Some(password) = matches.get_one::<String>("password") {
        let user_inputs: Vec<&str> = matches
            .get_many::<String>("user-inputs")
            .unwrap_or_default()
            .map(|s| s.as_str())
            .collect();
        
        let verbose = matches.get_flag("verbose");
        analyze_password(password, &user_inputs, verbose);
    } else {
        println!("No password provided. Use --help for usage information or -i for interactive mode.");
    }
}

fn run_interactive_mode() {
    println!("=== Password Strength Analyzer ===");
    println!("Enter 'quit' or 'exit' to stop\n");
    
    loop {
        print!("Enter password to analyze: ");
        io::stdout().flush().unwrap();
        
        let mut password = String::new();
        if io::stdin().read_line(&mut password).is_err() {
            println!("Error reading input");
            continue;
        }
        
        let password = password.trim();
        
        if password.is_empty() {
            continue;
        }
        
        if password.eq_ignore_ascii_case("quit") || password.eq_ignore_ascii_case("exit") {
            println!("Goodbye!");
            break;
        }
        
        print!("Enter user inputs (comma-separated, optional): ");
        io::stdout().flush().unwrap();
        
        let mut user_inputs_str = String::new();
        io::stdin().read_line(&mut user_inputs_str).unwrap_or(0);
        
        let user_inputs: Vec<&str> = if user_inputs_str.trim().is_empty() {
            Vec::new()
        } else {
            user_inputs_str
                .trim()
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect()
        };
        
        analyze_password(password, &user_inputs, true);
        println!("{}", "─".repeat(50));
    }
}

fn analyze_password(password: &str, user_inputs: &[&str], verbose: bool) {
    let estimate = zxcvbn(password, user_inputs).unwrap();
    
    // Basic score and strength
    let strength = match estimate.score() {
        0 => "Very Weak",
        1 => "Weak", 
        2 => "Fair",
        3 => "Good",
        4 => "Strong",
        _ => "Unknown"
    };
    
    println!("Password: {}", "*".repeat(password.len()));
    println!("Score: {}/4 ({})", estimate.score(), strength);
    
    if verbose {
        // Time to crack estimates
        println!("Time to crack:");
        println!("  Online (throttled): {}", format_time(estimate.crack_times().online_throttling_100_per_hour()));
        println!("  Online (no throttling): {}", format_time(estimate.crack_times().online_no_throttling_10_per_second()));
        println!("  Offline (slow hash): {}", format_time(estimate.crack_times().offline_slow_hashing_1e4_per_second()));
        println!("  Offline (fast hash): {}", format_time(estimate.crack_times().offline_fast_hashing_1e10_per_second()));
        
        // Entropy and guesses
        println!("Guesses: {}", format_number(estimate.guesses() as f64));
        
        // Feedback
        if let Some(feedback) = estimate.feedback() {
            if let Some(warning) = feedback.warning() {
                println!("Warning: {}", warning);
            }
            
            let suggestions = feedback.suggestions();
            if !suggestions.is_empty() {
                println!("Suggestions:");
                for suggestion in suggestions {
                    println!("  • {}", suggestion);
                }
            }
        }
    } else {
        // Condensed output
        println!("Time to crack (offline): {}", format_time(estimate.crack_times().offline_slow_hashing_1e4_per_second()));
        
        if let Some(feedback) = estimate.feedback() {
            if let Some(warning) = feedback.warning() {
                println!("Warning: {}", warning);
            }
        }
    }
}

fn format_time(seconds: CrackTimeSeconds) -> String {
    let seconds = match seconds {
        CrackTimeSeconds::Float(f) => f,
        CrackTimeSeconds::Integer(i) => i as f64,
    }; 
    if seconds < 1.0 {
        "instant".to_string()
    } else if seconds < 60.0 {
        format!("{:.1} seconds", seconds)
    } else if seconds < 3600.0 {
        format!("{:.1} minutes", seconds / 60.0)
    } else if seconds < 86400.0 {
        format!("{:.1} hours", seconds / 3600.0)
    } else if seconds < 2592000.0 { // 30 days
        format!("{:.1} days", seconds / 86400.0)
    } else if seconds < 31536000.0 { // 365 days
        format!("{:.1} months", seconds / 2592000.0)
    } else if seconds < f64::INFINITY {
        format!("{:.1} years", seconds / 31536000.0)
    } else {
        "centuries".to_string()
    }
}

fn format_number(num: f64) -> String {
    if num < 1000.0 {
        format!("{:.0}", num)
    } else if num < 1_000_000.0 {
        format!("{:.1}K", num / 1000.0)
    } else if num < 1_000_000_000.0 {
        format!("{:.1}M", num / 1_000_000.0)
    } else if num < 1_000_000_000_000.0 {
        format!("{:.1}B", num / 1_000_000_000.0)
    } else {
        format!("{:.1}T", num / 1_000_000_000_000.0)
    }
}
