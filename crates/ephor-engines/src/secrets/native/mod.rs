pub mod detector;
pub mod git_stream;
pub mod rules;
pub mod scanner;

pub use detector::{shannon_entropy, NativeSecretsDetector, NATIVE_SECRETS_ENGINE_NAME};
pub use rules::{AllowlistCondition, CompiledRulePack, RegexTarget, RuleCompileError};
pub use scanner::NativeSecretsScanner;
