pub mod decoders;
pub mod detector;
pub mod git_stream;
pub mod rules;
pub mod scanner;
pub mod validators;

pub use decoders::DecoderKind;
pub use detector::{shannon_entropy, NativeSecretsDetector, NATIVE_SECRETS_ENGINE_NAME};
pub use git_stream::{CliGitHistoryBackend, GitHistoryBackend};
pub use rules::{AllowlistCondition, CompiledRulePack, RegexTarget, RuleCompileError};
pub use scanner::NativeSecretsScanner;
pub use validators::{github_crc32_checksum, SecretValidator};
