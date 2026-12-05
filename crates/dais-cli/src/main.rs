//! DAIS CLI binary (`dais`).

use std::env;
use std::process;

fn print_help() {
    println!("dais 0.1.0 - Delete firewall and selective undo layer for AI agents on PostgreSQL");
    println!();
    println!("USAGE:");
    println!("    dais <COMMAND> [OPTIONS]");
    println!();
    println!("COMMANDS:");
    println!("    init        Initialize DAIS for a database and workspace");
    println!("    approve     Approve a held statement");
    println!("    reject      Reject a held statement");
    println!("    undo        Preview or apply selective undo");
    println!("    history     Show recent agent sessions and changes");
    println!("    kill        Terminate agent sessions");
    println!("    lockdown    Toggle emergency lockdown");
    println!("    verify      Verify signed receipt chains offline");
    println!("    report      Generate summary report");
    println!("    hook        Run shell-command guard hook");
    println!();
    println!("OPTIONS:");
    println!("    -h, --help  Print help information");
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return;
    }
    eprintln!("dais: command '{}' is not yet implemented", args[0]);
    process::exit(1);
}

#[cfg(test)]
mod tests {
    #[test]
    fn cli_placeholder() {
        assert_eq!(1 + 1, 2);
    }
}
