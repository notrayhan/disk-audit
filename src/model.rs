use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Label {
    Safe,
    CheckFirst,
    Keep,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckStatus {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OsInfo {
    pub family: String,
    pub name: String,
    pub version: String,
    pub arch: String,
    pub is_wsl: bool,
    pub elevated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DriveSummary {
    pub total_bytes: Option<u64>,
    pub available_bytes: Option<u64>,
    pub scanned_files: u64,
    pub scanned_dirs: u64,
    pub scanned_bytes: u64,
    pub error_count: u64,
    pub sample_errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub id: String,
    pub category: String,
    pub path: String,
    pub size_bytes: u64,
    pub label: Label,
    pub reasons: Vec<String>,
    pub evidence: BTreeMap<String, serde_json::Value>,
    pub checks_used: Vec<String>,
    pub suggested_action: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FolderSummary {
    pub path: String,
    pub size_bytes: u64,
    pub file_count: u64,
    pub error_count: u64,
    pub label: Label,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub schema_version: u32,
    pub tool_version: String,
    pub scan_root: String,
    pub read_only: bool,
    pub elapsed_ms: u64,
    pub os: OsInfo,
    pub drive: DriveSummary,
    pub checks: Vec<CheckStatus>,
    pub findings: Vec<Finding>,
    pub top_unknown_folders: Vec<FolderSummary>,
}

/// Fail-closed label gate: `Safe` is downgraded to `CheckFirst` if any required OS check failed,
/// an active process or startup entry references the item, or cloud/local-media risk is present.
pub fn finalize_label(
    proposed: Label,
    required_checks_ok: bool,
    has_active_ref: bool,
    has_cloud_or_media_risk: bool,
    reasons: &mut Vec<String>,
) -> Label {
    if proposed == Label::Keep {
        return Label::Keep;
    }
    if proposed != Label::Safe {
        return proposed;
    }

    let mut label = Label::Safe;
    if !required_checks_ok {
        reasons
            .push("Downgraded to check_first because a required OS check did not succeed.".into());
        label = Label::CheckFirst;
    }
    if has_active_ref {
        reasons.push(
            "Downgraded to check_first because an active process or startup entry references it."
                .into(),
        );
        label = Label::CheckFirst;
    }
    if has_cloud_or_media_risk {
        reasons.push(
            "Downgraded to check_first because it may contain synced or local-only user files."
                .into(),
        );
        label = Label::CheckFirst;
    }
    label
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_stays_safe_when_all_guards_clear() {
        let mut reasons = vec!["Known cache.".to_string()];
        let label = finalize_label(Label::Safe, true, false, false, &mut reasons);
        assert_eq!(label, Label::Safe);
        assert_eq!(reasons.len(), 1);
    }

    #[test]
    fn safe_downgrades_when_check_fails() {
        let mut reasons = Vec::new();
        let label = finalize_label(Label::Safe, false, false, false, &mut reasons);
        assert_eq!(label, Label::CheckFirst);
        assert_eq!(reasons.len(), 1);
    }

    #[test]
    fn safe_downgrades_on_active_ref_and_cloud_risk() {
        let mut reasons = Vec::new();
        let label = finalize_label(Label::Safe, true, true, true, &mut reasons);
        assert_eq!(label, Label::CheckFirst);
        assert_eq!(reasons.len(), 2);
    }

    #[test]
    fn keep_is_never_downgraded() {
        let mut reasons = Vec::new();
        let label = finalize_label(Label::Keep, false, true, true, &mut reasons);
        assert_eq!(label, Label::Keep);
        assert!(reasons.is_empty());
    }
}
