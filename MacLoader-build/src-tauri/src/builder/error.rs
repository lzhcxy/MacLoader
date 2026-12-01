//! 结构化错误：把「错误是什么」从「错误说了什么」里分离出来。
//!
//! 现有代码全是 `Result<_, String>`，前端只能靠字符串包含判断类型
//! （例如用 `contains("mingw")` 决定要不要弹依赖引导页）。新模块统一用
//! [`AppError`]：带机器可读的 `kind`、人类可读的 `message`、可执行建议 `hint`。
//!
//! 渐进策略：**不做全量替换**。旧路径继续返回 `String`，需要跨层时用
//! `impl From<AppError> for String` 单向桥接；`Display` 只输出 `message`，
//! 保证既有测试对日志文案的断言继续成立。

use serde::Serialize;

/// 错误分类。新增分类时同步补 [`ErrorKind::code`] 与 `as_str`，
/// 前端与 CLI 都按 `code()` 分支，不按 message 匹配。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    /// 外部工具缺失（mingw / windres / osslsigncode / openssl / php / wine）
    ToolMissing,
    /// 参数或配置值非法
    Validate,
    /// 载荷读取/解析/转换失败
    Payload,
    /// 交叉编译失败
    Compile,
    /// 签名或时间戳失败
    Sign,
    /// 文件系统读写失败
    Io,
    /// 配置加载/迁移/校验失败
    Config,
    /// 宿主环境检测未通过（仅在 strict 模式下成为错误）
    EnvCheck,
    /// 完整性清单生成或校验失败
    Integrity,
    /// 兜底：不该发生的内部状态
    Internal,
}

impl ErrorKind {
    /// 稳定的机器可读代码。改动等于破坏契约，前端与脚本都依赖它。
    pub fn code(&self) -> &'static str {
        match self {
            ErrorKind::ToolMissing => "E_TOOL_MISSING",
            ErrorKind::Validate => "E_VALIDATE",
            ErrorKind::Payload => "E_PAYLOAD",
            ErrorKind::Compile => "E_COMPILE",
            ErrorKind::Sign => "E_SIGN",
            ErrorKind::Io => "E_IO",
            ErrorKind::Config => "E_CONFIG",
            ErrorKind::EnvCheck => "E_ENVCHECK",
            ErrorKind::Integrity => "E_INTEGRITY",
            ErrorKind::Internal => "E_INTERNAL",
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ErrorKind::ToolMissing => "tool_missing",
            ErrorKind::Validate => "validate",
            ErrorKind::Payload => "payload",
            ErrorKind::Compile => "compile",
            ErrorKind::Sign => "sign",
            ErrorKind::Io => "io",
            ErrorKind::Config => "config",
            ErrorKind::EnvCheck => "envcheck",
            ErrorKind::Integrity => "integrity",
            ErrorKind::Internal => "internal",
        }
    }
}

/// 结构化错误。`message` 直接进现有日志（保持中文语气与文案），
/// `hint` 只进结构化通道（前端提示条 / `--json` 输出）。
#[derive(Debug, Clone, Serialize)]
pub struct AppError {
    pub kind: ErrorKind,
    pub message: String,
    #[serde(default)]
    pub hint: String,
    #[serde(default)]
    pub stage: Option<String>,
}

impl AppError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            hint: String::new(),
            stage: None,
        }
    }

    /// 带建议的构造：`hint` 写「怎么修」，不要复述错误。
    pub fn with_hint(kind: ErrorKind, message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            hint: hint.into(),
            stage: None,
        }
    }

    pub fn at(mut self, stage: impl Into<String>) -> Self {
        self.stage = Some(stage.into());
        self
    }

    pub fn code(&self) -> &'static str {
        self.kind.code()
    }

    pub fn tool_missing(tool: impl Into<String>, hint: impl Into<String>) -> Self {
        Self::with_hint(
            ErrorKind::ToolMissing,
            format!("未找到 {}", tool.into()),
            hint,
        )
    }

    pub fn validate(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Validate, msg)
    }

    pub fn config(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Config, msg)
    }

    pub fn integrity(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Integrity, msg)
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::Internal, msg)
    }

    /// 完整文案（message + hint），用于 CLI `--json` 之外的人读场景。
    pub fn full_text(&self) -> String {
        if self.hint.is_empty() {
            self.message.clone()
        } else {
            format!("{}（{}）", self.message, self.hint)
        }
    }
}

/// `Display` 只输出 message —— 现有日志与测试断言依赖这个口径。
impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AppError {}

/// 单向桥接：新代码的错误可以塞进旧接口的 `Result<_, String>`。
impl From<AppError> for String {
    fn from(e: AppError) -> String {
        e.message
    }
}

impl From<std::io::Error> for AppError {
    fn from(e: std::io::Error) -> Self {
        Self::new(ErrorKind::Io, e.to_string())
    }
}

impl From<std::io::Error> for ErrorKind {
    fn from(_: std::io::Error) -> Self {
        ErrorKind::Io
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_stable() {
        // 这些字符串是前端与脚本的契约，改动必须是有意识的破坏性变更。
        let all = [
            (ErrorKind::ToolMissing, "E_TOOL_MISSING"),
            (ErrorKind::Validate, "E_VALIDATE"),
            (ErrorKind::Payload, "E_PAYLOAD"),
            (ErrorKind::Compile, "E_COMPILE"),
            (ErrorKind::Sign, "E_SIGN"),
            (ErrorKind::Io, "E_IO"),
            (ErrorKind::Config, "E_CONFIG"),
            (ErrorKind::EnvCheck, "E_ENVCHECK"),
            (ErrorKind::Integrity, "E_INTEGRITY"),
            (ErrorKind::Internal, "E_INTERNAL"),
        ];
        for (k, code) in all {
            assert_eq!(k.code(), code);
            assert!(!k.as_str().is_empty());
        }
    }

    #[test]
    fn display_is_message_only() {
        // 旧测试断言日志里出现特定中文；Display 不能把 hint 拼进去。
        let e = AppError::with_hint(ErrorKind::Validate, "编码形态无效", "可用: uuid|b64");
        assert_eq!(e.to_string(), "编码形态无效");
        assert!(e.full_text().contains("可用: uuid|b64"));
    }

    #[test]
    fn converts_to_string_without_hint() {
        let e = AppError::tool_missing("mingw-w64", "brew install mingw-w64");
        let s: String = e.into();
        assert_eq!(s, "未找到 mingw-w64");
    }

    #[test]
    fn io_error_maps_to_io_kind() {
        let e: AppError = std::io::Error::new(std::io::ErrorKind::NotFound, "no file").into();
        assert_eq!(e.kind, ErrorKind::Io);
        assert!(e.to_string().contains("no file"));
    }

    #[test]
    fn stage_is_optional_and_serializes() {
        let e = AppError::new(ErrorKind::Compile, "编译失败").at("compile");
        let j = serde_json::to_value(&e).expect("应可序列化");
        assert_eq!(j["kind"], "compile");
        assert_eq!(j["stage"], "compile");
        assert_eq!(j["message"], "编译失败");
    }
}
