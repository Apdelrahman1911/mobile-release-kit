//! Owner-approved (#81, OD-12) Windows elevated-permissions policy and closed
//! four-operation allowlist.
//!
//! Ordinary Medium-IL execution remains the sole default desktop mode
//! (`security::token_facts` is unchanged and continues to refuse elevated
//! tokens). This module provides strictly separate, fail-closed admission and
//! request validation for an explicitly user-initiated, interactive High-IL
//! administrator helper session.
//!
//! Explicitly denied by construction:
//! - Generic commands, shell strings, environment overrides, or arbitrary paths
//! - High-IL WebView2 hosting
//! - Any access to %USERPROFILE%, %LOCALAPPDATA%, %APPDATA%, project trees, or
//!   the DPAPI / Windows Credential Manager vault while elevated
//! - NT AUTHORITY\SYSTEM, Session 0 / service tokens, alternate-user `runas`,
//!   impersonation, restricted, AppContainer, UIAccess, or built-in
//!   Administrator (RID 500) without a linked Medium token.

use super::{Error, GroupFact, Result, Sid, TokenIdentity, BUFFER};
use super::decode::{span, u32_at, u64_at};
use super::security;
use std::collections::VecDeque;
use std::mem::{offset_of, size_of};
use windows_sys::Win32::Security as S;
use windows_sys::Win32::System::SystemServices as SS;

const MAX_REPLAY_ENTRIES: usize = 256;
const MIN_GENERATION_ID_LEN: usize = 8;
const MAX_GENERATION_ID_LEN: usize = 64;
const BUILTIN_ADMIN_RID: u32 = 500;

/// Single validated installed runtime generation directory name (`^[a-z0-9-]{8,64}$`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenerationId(String);

impl GenerationId {
    pub fn parse(raw: &str) -> Result<Self> {
        let bytes = raw.as_bytes();
        if bytes.len() < MIN_GENERATION_ID_LEN || bytes.len() > MAX_GENERATION_ID_LEN {
            return Err(Error::Unsafe);
        }
        if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
            return Err(Error::Unsafe);
        }
        if !bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-') {
            return Err(Error::Unsafe);
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Fixed Windows Installer action bound strictly to the compiled `ProductCodeW`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MsiAction {
    Repair,
    Uninstall,
}

/// Closed four-operation allowlist approved under #81 / OD-12.
/// Adding any new variant requires separate independent security review.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ElevatedOperation {
    InspectMachineInstallation {
        nonce: [u8; 32],
    },
    RepairRuntimeGenerationAcls {
        generation_id: GenerationId,
        expected_manifest_sha256: [u8; 32],
        nonce: [u8; 32],
    },
    PruneSupersededRuntimeGeneration {
        generation_id: GenerationId,
        nonce: [u8; 32],
    },
    InvokeInstalledMsiRepairOrUninstall {
        action: MsiAction,
        nonce: [u8; 32],
    },
}

impl ElevatedOperation {
    pub fn nonce(&self) -> &[u8; 32] {
        match self {
            Self::InspectMachineInstallation { nonce }
            | Self::RepairRuntimeGenerationAcls { nonce, .. }
            | Self::PruneSupersededRuntimeGeneration { nonce, .. }
            | Self::InvokeInstalledMsiRepairOrUninstall { nonce, .. } => nonce,
        }
    }

    pub fn requires_visible_confirmation(&self) -> bool {
        !matches!(self, Self::InspectMachineInstallation { .. })
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::InspectMachineInstallation { .. } => "InspectMachineInstallation",
            Self::RepairRuntimeGenerationAcls { .. } => "RepairRuntimeGenerationAcls",
            Self::PruneSupersededRuntimeGeneration { .. } => "PruneSupersededRuntimeGeneration",
            Self::InvokeInstalledMsiRepairOrUninstall { .. } => "InvokeInstalledMsiRepairOrUninstall",
        }
    }
}

/// Fixed machine-scope target categories permitted for elevated operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MachineTarget {
    ProgramFilesInstallRoot,
    ProgramFilesVersionGeneration,
    ProgramDataStateRoot,
    CompiledProductCode,
}

/// Explicit denial guard ensuring elevated operations can never target
/// user-profile paths, workspaces, vault/DPAPI, or WebView2 surfaces.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ElevatedResourceRequest {
    Machine(MachineTarget),
    UserProfileOrWorkspace,
    CredentialVaultOrDpapi,
    WebView2Host,
    ArbitraryPathOrCommand,
}

pub fn require_permitted_resource(
    operation: &ElevatedOperation,
    resource: ElevatedResourceRequest,
) -> Result<()> {
    match (operation, resource) {
        (
            ElevatedOperation::InspectMachineInstallation { .. },
            ElevatedResourceRequest::Machine(
                MachineTarget::ProgramFilesInstallRoot
                | MachineTarget::ProgramFilesVersionGeneration
                | MachineTarget::ProgramDataStateRoot,
            ),
        ) => Ok(()),
        (
            ElevatedOperation::RepairRuntimeGenerationAcls { .. },
            ElevatedResourceRequest::Machine(MachineTarget::ProgramFilesVersionGeneration),
        ) => Ok(()),
        (
            ElevatedOperation::PruneSupersededRuntimeGeneration { .. },
            ElevatedResourceRequest::Machine(
                MachineTarget::ProgramFilesVersionGeneration | MachineTarget::ProgramDataStateRoot,
            ),
        ) => Ok(()),
        (
            ElevatedOperation::InvokeInstalledMsiRepairOrUninstall { .. },
            ElevatedResourceRequest::Machine(MachineTarget::CompiledProductCode),
        ) => Ok(()),
        _ => Err(Error::Unsafe),
    }
}

/// Bounded single-use anti-replay nonce ledger for Medium -> High requests.
#[derive(Default)]
pub struct AntiReplayNonceLedger {
    seen: VecDeque<[u8; 32]>,
}

impl AntiReplayNonceLedger {
    pub fn new() -> Self {
        Self { seen: VecDeque::new() }
    }

    pub fn claim(&mut self, nonce: &[u8; 32]) -> Result<()> {
        if nonce.iter().all(|b| *b == 0) {
            return Err(Error::Unsafe);
        }
        if self.seen.iter().any(|prior| prior == nonce) {
            return Err(Error::Unsafe);
        }
        if self.seen.len() >= MAX_REPLAY_ENTRIES {
            let _ = self.seen.pop_front();
        }
        self.seen.push_back(*nonce);
        Ok(())
    }
}

/// Admitted interactive High-IL linked administrator session facts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ElevatedTokenFacts {
    pub identity: TokenIdentity,
    pub user: Sid,
    pub session_id: u32,
    pub groups: Vec<GroupFact>,
}

/// Interactive session binding observed from the caller's Medium-IL token and
/// active Windows desktop session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InteractiveSessionBinding<'a> {
    pub linked_medium_user: &'a Sid,
    pub active_interactive_user: &'a Sid,
    pub token_session_id: u32,
    pub active_interactive_session_id: u32,
    pub interactive_window_station: bool,
    pub explicit_uac_opt_in: bool,
}

fn sid_is(sid: &Sid, authority: u8, sub: &[u32]) -> bool {
    let b = sid.bytes();
    b.len() == 8 + sub.len() * 4
        && b[0] == 1
        && b[1] as usize == sub.len()
        && b[2..8] == [0, 0, 0, 0, 0, authority]
        && sub
            .iter()
            .enumerate()
            .all(|(i, n)| u32_at(b, 8 + i * 4) == Ok(*n))
}

fn non_rid500_account_sid(sid: &Sid) -> bool {
    let b = sid.bytes();
    if b.len() != 28 || b[0] != 1 || b[1] != 5 || b[2..8] != [0, 0, 0, 0, 0, 5] {
        return false;
    }
    if u32_at(b, 8) != Ok(21) {
        return false;
    }
    // Reject built-in Administrator (RID 500) by default under #81.
    u32_at(b, 24).is_ok_and(|rid| rid != BUILTIN_ADMIN_RID)
}

fn pointed_sid(raw: &[u8], field: usize, minimum: usize) -> Result<Sid> {
    let pointer = usize::try_from(u64_at(raw, field)?).map_err(|_| Error::Unsafe)?;
    let offset = pointer.checked_sub(raw.as_ptr() as usize).ok_or(Error::Unsafe)?;
    if offset < minimum || offset % 4 != 0 {
        return Err(Error::Unsafe);
    }
    security::sid_at(raw, offset, raw.len())
}

fn elevated_groups(raw: &[u8], count: u32) -> Result<Vec<GroupFact>> {
    let header = offset_of!(S::TOKEN_GROUPS, Groups);
    if raw.len() > BUFFER
        || u32_at(raw, offset_of!(S::TOKEN_GROUPS, GroupCount))? != count
        || count > 256
    {
        return Err(Error::Unsafe);
    }
    let extent = header
        .checked_add(count as usize * size_of::<S::SID_AND_ATTRIBUTES>())
        .ok_or(Error::Bounds)?;
    span(raw, 0, extent)?;
    let known = (SS::SE_GROUP_MANDATORY
        | SS::SE_GROUP_ENABLED_BY_DEFAULT
        | SS::SE_GROUP_ENABLED
        | SS::SE_GROUP_OWNER
        | SS::SE_GROUP_USE_FOR_DENY_ONLY
        | SS::SE_GROUP_INTEGRITY
        | SS::SE_GROUP_INTEGRITY_ENABLED
        | SS::SE_GROUP_RESOURCE
        | SS::SE_GROUP_LOGON_ID) as u32;
    let mut result = Vec::new();
    let mut admin_owner_enabled = false;
    for i in 0..count as usize {
        let base = header + i * size_of::<S::SID_AND_ATTRIBUTES>();
        let sid = pointed_sid(raw, base + offset_of!(S::SID_AND_ATTRIBUTES, Sid), extent)?;
        let attributes = u32_at(raw, base + offset_of!(S::SID_AND_ATTRIBUTES, Attributes))?;
        if attributes & !known != 0 {
            return Err(Error::Unsafe);
        }
        if attributes & SS::SE_GROUP_USE_FOR_DENY_ONLY as u32 != 0
            && attributes & SS::SE_GROUP_ENABLED as u32 != 0
        {
            return Err(Error::Unsafe);
        }
        if result.iter().any(|prior: &GroupFact| prior.sid == sid) {
            return Err(Error::Unsafe);
        }
        // Reject SYSTEM or TrustedInstaller group elevation inside user elevated mode.
        if sid_is(&sid, 5, &[18])
            || sid_is(&sid, 5, &[80, 956008885, 3418522649, 1831038044, 1853292631, 2271478464])
        {
            return Err(Error::Unsafe);
        }
        if sid_is(&sid, 5, &[32, 544]) {
            let required = (SS::SE_GROUP_ENABLED | SS::SE_GROUP_OWNER) as u32;
            let forbidden =
                (SS::SE_GROUP_USE_FOR_DENY_ONLY | SS::SE_GROUP_INTEGRITY | SS::SE_GROUP_RESOURCE)
                    as u32;
            if attributes & required == required && attributes & forbidden == 0 {
                admin_owner_enabled = true;
            }
        }
        result.push(GroupFact { sid, attributes });
    }
    if !admin_owner_enabled {
        return Err(Error::Unsafe);
    }
    Ok(result)
}

/// Fail-closed admission gate for an explicitly user-initiated, interactive
/// High-IL elevated session (#81, OD-12).
#[allow(clippy::too_many_arguments)]
pub fn admit_elevated_interactive_token(
    identity: TokenIdentity,
    token_type: u32,
    elevated: u32,
    elevation_type: u32,
    ui_access: u32,
    virtualization: u32,
    restricted: u32,
    app_container: u32,
    user: &[u8],
    integrity: &[u8],
    group_bytes: &[u8],
    binding: &InteractiveSessionBinding<'_>,
) -> Result<ElevatedTokenFacts> {
    if !binding.explicit_uac_opt_in
        || !binding.interactive_window_station
        || binding.token_session_id == 0
        || binding.token_session_id != binding.active_interactive_session_id
    {
        return Err(Error::Unsafe);
    }
    if [user.len(), integrity.len(), group_bytes.len()]
        .iter()
        .any(|n| *n > BUFFER)
        || token_type != S::TokenPrimary as u32
        || elevated != 1
        || elevation_type != S::TokenElevationTypeFull as u32
        || ui_access != 0
        || virtualization != 0
        || restricted != 0
        || app_container != 0
        || user.len() < size_of::<S::TOKEN_USER>()
        || integrity.len() < size_of::<S::TOKEN_MANDATORY_LABEL>()
    {
        return Err(Error::Unsafe);
    }
    let user_sid = pointed_sid(
        user,
        offset_of!(S::TOKEN_USER, User) + offset_of!(S::SID_AND_ATTRIBUTES, Sid),
        size_of::<S::TOKEN_USER>(),
    )?;
    if !non_rid500_account_sid(&user_sid)
        || u32_at(
            user,
            offset_of!(S::TOKEN_USER, User) + offset_of!(S::SID_AND_ATTRIBUTES, Attributes),
        )? != 0
    {
        return Err(Error::Unsafe);
    }
    // Same-user SID binding: rejects alternate-credential (`runas`) elevation.
    if user_sid != *binding.linked_medium_user || user_sid != *binding.active_interactive_user {
        return Err(Error::Unsafe);
    }
    let label = pointed_sid(
        integrity,
        offset_of!(S::TOKEN_MANDATORY_LABEL, Label) + offset_of!(S::SID_AND_ATTRIBUTES, Sid),
        size_of::<S::TOKEN_MANDATORY_LABEL>(),
    )?;
    let il_attrs = u32_at(
        integrity,
        offset_of!(S::TOKEN_MANDATORY_LABEL, Label)
            + offset_of!(S::SID_AND_ATTRIBUTES, Attributes),
    )?;
    // Strictly High IL (S-1-16-12288); rejects Medium (8192) and SYSTEM (16384).
    if !sid_is(&label, 16, &[12288])
        || il_attrs != (SS::SE_GROUP_INTEGRITY | SS::SE_GROUP_INTEGRITY_ENABLED) as u32
    {
        return Err(Error::Unsafe);
    }
    let groups = elevated_groups(group_bytes, identity.groups)?;
    Ok(ElevatedTokenFacts {
        identity,
        user: user_sid,
        session_id: binding.token_session_id,
        groups,
    })
}

/// Validates that an admitted elevated session may execute a single allowlisted
/// operation against a permitted machine target, claiming its single-use nonce.
pub fn authorize_elevated_request(
    session: &ElevatedTokenFacts,
    ledger: &mut AntiReplayNonceLedger,
    operation: &ElevatedOperation,
    target: ElevatedResourceRequest,
    user_confirmed_dialog: bool,
) -> Result<()> {
    if session.session_id == 0 || !non_rid500_account_sid(&session.user) {
        return Err(Error::Unsafe);
    }
    if operation.requires_visible_confirmation() && !user_confirmed_dialog {
        return Err(Error::Unsafe);
    }
    require_permitted_resource(operation, target)?;
    ledger.claim(operation.nonce())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_sid(authority: u8, sub: &[u32]) -> Sid {
        let mut bytes = vec![1, sub.len() as u8, 0, 0, 0, 0, 0, authority];
        for value in sub {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        match security::sid_at(&bytes, 0, bytes.len()) {
            Ok(parsed) => parsed,
            Err(_) => panic!("valid test SID failed to parse"),
        }
    }

    fn standard_admin_user() -> Sid { make_sid(5, &[21, 11, 22, 33, 1001]) }
    fn other_user() -> Sid { make_sid(5, &[21, 11, 22, 33, 1002]) }
    fn rid500_admin() -> Sid { make_sid(5, &[21, 11, 22, 33, 500]) }
    fn system_sid() -> Sid { make_sid(5, &[18]) }
    fn admins_sid() -> Sid { make_sid(5, &[32, 544]) }
    fn users_sid() -> Sid { make_sid(5, &[32, 545]) }
    fn medium_il() -> Sid { make_sid(16, &[8192]) }
    fn high_il() -> Sid { make_sid(16, &[12288]) }
    fn system_il() -> Sid { make_sid(16, &[16384]) }

    fn aligned(v: usize) -> usize { (v + 3) & !3 }

    fn sid_struct(header: usize, sid_off: usize, attr_off: usize, sid: &Sid, attrs: u32) -> Vec<u8> {
        let offset = aligned(header);
        let mut raw = vec![0u8; offset + sid.bytes().len()];
        raw[offset..offset + sid.bytes().len()].copy_from_slice(sid.bytes());
        let ptr = (raw.as_ptr() as usize + offset) as u64;
        raw[sid_off..sid_off + 8].copy_from_slice(&ptr.to_le_bytes());
        raw[attr_off..attr_off + 4].copy_from_slice(&attrs.to_le_bytes());
        raw
    }

    fn user_buf(sid: &Sid) -> Vec<u8> {
        sid_struct(
            size_of::<S::TOKEN_USER>(),
            offset_of!(S::TOKEN_USER, User) + offset_of!(S::SID_AND_ATTRIBUTES, Sid),
            offset_of!(S::TOKEN_USER, User) + offset_of!(S::SID_AND_ATTRIBUTES, Attributes),
            sid,
            0,
        )
    }

    fn il_buf(sid: &Sid) -> Vec<u8> {
        sid_struct(
            size_of::<S::TOKEN_MANDATORY_LABEL>(),
            offset_of!(S::TOKEN_MANDATORY_LABEL, Label) + offset_of!(S::SID_AND_ATTRIBUTES, Sid),
            offset_of!(S::TOKEN_MANDATORY_LABEL, Label)
                + offset_of!(S::SID_AND_ATTRIBUTES, Attributes),
            sid,
            (SS::SE_GROUP_INTEGRITY | SS::SE_GROUP_INTEGRITY_ENABLED) as u32,
        )
    }

    fn groups_buf(entries: &[(Sid, u32)]) -> Vec<u8> {
        let header = offset_of!(S::TOKEN_GROUPS, Groups);
        let extent = aligned(header + entries.len() * size_of::<S::SID_AND_ATTRIBUTES>());
        let total = extent + entries.iter().map(|(s, _)| aligned(s.bytes().len())).sum::<usize>();
        let mut raw = vec![0u8; total];
        raw[offset_of!(S::TOKEN_GROUPS, GroupCount)..offset_of!(S::TOKEN_GROUPS, GroupCount) + 4]
            .copy_from_slice(&(entries.len() as u32).to_le_bytes());
        let mut cursor = extent;
        for (i, (sid, attrs)) in entries.iter().enumerate() {
            raw[cursor..cursor + sid.bytes().len()].copy_from_slice(sid.bytes());
            let ptr = (raw.as_ptr() as usize + cursor) as u64;
            let base = header + i * size_of::<S::SID_AND_ATTRIBUTES>();
            raw[base + offset_of!(S::SID_AND_ATTRIBUTES, Sid)
                ..base + offset_of!(S::SID_AND_ATTRIBUTES, Sid) + 8]
                .copy_from_slice(&ptr.to_le_bytes());
            raw[base + offset_of!(S::SID_AND_ATTRIBUTES, Attributes)
                ..base + offset_of!(S::SID_AND_ATTRIBUTES, Attributes) + 4]
                .copy_from_slice(&attrs.to_le_bytes());
            cursor += aligned(sid.bytes().len());
        }
        raw
    }

    fn base_id(groups: u32) -> TokenIdentity {
        TokenIdentity { token_id: 7, authentication_id: 8, modified_id: 9, groups, privileges: 5 }
    }

    fn valid_groups() -> Vec<u8> {
        groups_buf(&[
            (users_sid(), (SS::SE_GROUP_MANDATORY | SS::SE_GROUP_ENABLED) as u32),
            (admins_sid(), (SS::SE_GROUP_ENABLED | SS::SE_GROUP_OWNER) as u32),
        ])
    }

    #[test]
    fn admits_explicit_same_user_interactive_high_il_linked_token() {
        let user = standard_admin_user();
        let u = user_buf(&user);
        let il = il_buf(&high_il());
        let g = valid_groups();
        let binding = InteractiveSessionBinding {
            linked_medium_user: &user,
            active_interactive_user: &user,
            token_session_id: 1,
            active_interactive_session_id: 1,
            interactive_window_station: true,
            explicit_uac_opt_in: true,
        };
        let admitted = admit_elevated_interactive_token(
            base_id(2),
            S::TokenPrimary as u32,
            1,
            S::TokenElevationTypeFull as u32,
            0,
            0,
            0,
            0,
            &u,
            &il,
            &g,
            &binding,
        );
        assert!(admitted.is_ok());
    }

    #[test]
    fn refuses_system_session0_rid500_runas_impersonation_and_missing_uac() {
        let user = standard_admin_user();
        let other = other_user();
        let r500 = rid500_admin();
        let sys = system_sid();
        let u = user_buf(&user);
        let il = il_buf(&high_il());
        let g = valid_groups();
        let base_binding = InteractiveSessionBinding {
            linked_medium_user: &user,
            active_interactive_user: &user,
            token_session_id: 1,
            active_interactive_session_id: 1,
            interactive_window_station: true,
            explicit_uac_opt_in: true,
        };

        // Missing explicit UAC opt-in
        let mut no_uac = base_binding.clone();
        no_uac.explicit_uac_opt_in = false;
        assert_eq!(
            admit_elevated_interactive_token(base_id(2), S::TokenPrimary as u32, 1, S::TokenElevationTypeFull as u32, 0, 0, 0, 0, &u, &il, &g, &no_uac),
            Err(Error::Unsafe)
        );
        // Session 0 / non-interactive window station
        let mut sess0 = base_binding.clone();
        sess0.token_session_id = 0;
        sess0.active_interactive_session_id = 0;
        assert_eq!(
            admit_elevated_interactive_token(base_id(2), S::TokenPrimary as u32, 1, S::TokenElevationTypeFull as u32, 0, 0, 0, 0, &u, &il, &g, &sess0),
            Err(Error::Unsafe)
        );
        let mut non_interactive = base_binding.clone();
        non_interactive.interactive_window_station = false;
        assert_eq!(
            admit_elevated_interactive_token(base_id(2), S::TokenPrimary as u32, 1, S::TokenElevationTypeFull as u32, 0, 0, 0, 0, &u, &il, &g, &non_interactive),
            Err(Error::Unsafe)
        );
        // Alternate-user runas elevation
        let runas = InteractiveSessionBinding { active_interactive_user: &other, ..base_binding.clone() };
        assert_eq!(
            admit_elevated_interactive_token(base_id(2), S::TokenPrimary as u32, 1, S::TokenElevationTypeFull as u32, 0, 0, 0, 0, &u, &il, &g, &runas),
            Err(Error::Unsafe)
        );
        // Built-in Administrator RID 500 refused
        let r500_binding = InteractiveSessionBinding { linked_medium_user: &r500, active_interactive_user: &r500, ..base_binding.clone() };
        assert_eq!(
            admit_elevated_interactive_token(base_id(2), S::TokenPrimary as u32, 1, S::TokenElevationTypeFull as u32, 0, 0, 0, 0, &user_buf(&r500), &il, &g, &r500_binding),
            Err(Error::Unsafe)
        );
        // SYSTEM user or SYSTEM IL or Medium IL refused
        let sys_binding = InteractiveSessionBinding { linked_medium_user: &sys, active_interactive_user: &sys, ..base_binding.clone() };
        assert_eq!(
            admit_elevated_interactive_token(base_id(2), S::TokenPrimary as u32, 1, S::TokenElevationTypeFull as u32, 0, 0, 0, 0, &user_buf(&sys), &il_buf(&system_il()), &g, &sys_binding),
            Err(Error::Unsafe)
        );
        assert_eq!(
            admit_elevated_interactive_token(base_id(2), S::TokenPrimary as u32, 1, S::TokenElevationTypeFull as u32, 0, 0, 0, 0, &u, &il_buf(&medium_il()), &g, &base_binding),
            Err(Error::Unsafe)
        );
        // Impersonation, TokenElevationTypeDefault, UIAccess, restricted, AppContainer refused
        for (tt, et, ui, virt, restr, appc) in [
            (S::TokenImpersonation as u32, S::TokenElevationTypeFull as u32, 0, 0, 0, 0),
            (S::TokenPrimary as u32, S::TokenElevationTypeDefault as u32, 0, 0, 0, 0),
            (S::TokenPrimary as u32, S::TokenElevationTypeFull as u32, 1, 0, 0, 0),
            (S::TokenPrimary as u32, S::TokenElevationTypeFull as u32, 0, 1, 0, 0),
            (S::TokenPrimary as u32, S::TokenElevationTypeFull as u32, 0, 0, 1, 0),
            (S::TokenPrimary as u32, S::TokenElevationTypeFull as u32, 0, 0, 0, 1),
        ] {
            assert_eq!(
                admit_elevated_interactive_token(base_id(2), tt, 1, et, ui, virt, restr, appc, &u, &il, &g, &base_binding),
                Err(Error::Unsafe)
            );
        }
    }

    #[test]
    fn generation_id_rejects_traversal_injection_and_bad_shapes() {
        assert!(GenerationId::parse("win64-desktop-0213").is_ok());
        for bad in [
            "",
            "short",
            "../versions",
            "win64\\desktop",
            "win64/desktop",
            "win64:stream",
            "WIN64-UPPER",
            "-leading-dash",
            "trailing-dash-",
            "has space 1234",
            "gen;whoami",
            "a0123456789012345678901234567890123456789012345678901234567890123",
        ] {
            assert_eq!(GenerationId::parse(bad), Err(Error::Unsafe));
        }
    }

    #[test]
    fn allowlist_enforces_targets_confirmation_and_single_use_nonces() {
        let user = standard_admin_user();
        let u = user_buf(&user);
        let il = il_buf(&high_il());
        let g = valid_groups();
        let binding = InteractiveSessionBinding {
            linked_medium_user: &user,
            active_interactive_user: &user,
            token_session_id: 2,
            active_interactive_session_id: 2,
            interactive_window_station: true,
            explicit_uac_opt_in: true,
        };
        let Ok(session) = admit_elevated_interactive_token(
            base_id(2), S::TokenPrimary as u32, 1, S::TokenElevationTypeFull as u32, 0, 0, 0, 0, &u, &il, &g, &binding,
        ) else {
            panic!("valid elevated session must be admitted");
        };
        let mut ledger = AntiReplayNonceLedger::new();
        let nonce1 = [0x11u8; 32];
        let nonce2 = [0x22u8; 32];
        let zero = [0u8; 32];

        // 1. InspectMachineInstallation permitted on machine root without confirmation dialog
        let inspect = ElevatedOperation::InspectMachineInstallation { nonce: nonce1 };
        assert_eq!(inspect.name(), "InspectMachineInstallation");
        assert!(authorize_elevated_request(&session, &mut ledger, &inspect, ElevatedResourceRequest::Machine(MachineTarget::ProgramFilesInstallRoot), false).is_ok());
        // Replay with same nonce MUST refuse
        assert_eq!(
            authorize_elevated_request(&session, &mut ledger, &inspect, ElevatedResourceRequest::Machine(MachineTarget::ProgramFilesInstallRoot), false),
            Err(Error::Unsafe)
        );
        // Zero nonce MUST refuse
        let zero_op = ElevatedOperation::InspectMachineInstallation { nonce: zero };
        assert_eq!(
            authorize_elevated_request(&session, &mut ledger, &zero_op, ElevatedResourceRequest::Machine(MachineTarget::ProgramFilesInstallRoot), false),
            Err(Error::Unsafe)
        );

        // 2. Mutating operations require visible confirmation and strictly scoped target
        let Ok(gen_id) = GenerationId::parse("win64-desktop-0213") else {
            panic!("valid generation ID");
        };
        let repair = ElevatedOperation::RepairRuntimeGenerationAcls {
            generation_id: gen_id.clone(),
            expected_manifest_sha256: [0xABu8; 32],
            nonce: nonce2,
        };
        assert_eq!(
            authorize_elevated_request(&session, &mut ledger, &repair, ElevatedResourceRequest::Machine(MachineTarget::ProgramFilesVersionGeneration), false),
            Err(Error::Unsafe)
        );
        // Denied surfaces MUST ALWAYS refuse even with confirmation
        for denied in [
            ElevatedResourceRequest::UserProfileOrWorkspace,
            ElevatedResourceRequest::CredentialVaultOrDpapi,
            ElevatedResourceRequest::WebView2Host,
            ElevatedResourceRequest::ArbitraryPathOrCommand,
            ElevatedResourceRequest::Machine(MachineTarget::CompiledProductCode),
        ] {
            assert_eq!(
                authorize_elevated_request(&session, &mut ledger, &repair, denied, true),
                Err(Error::Unsafe)
            );
        }
        assert!(authorize_elevated_request(&session, &mut ledger, &repair, ElevatedResourceRequest::Machine(MachineTarget::ProgramFilesVersionGeneration), true).is_ok());

        // 3. PruneSupersededRuntimeGeneration & InvokeInstalledMsiRepairOrUninstall
        let prune = ElevatedOperation::PruneSupersededRuntimeGeneration { generation_id: gen_id, nonce: [0x33u8; 32] };
        assert!(authorize_elevated_request(&session, &mut ledger, &prune, ElevatedResourceRequest::Machine(MachineTarget::ProgramFilesVersionGeneration), true).is_ok());
        let msi = ElevatedOperation::InvokeInstalledMsiRepairOrUninstall { action: MsiAction::Repair, nonce: [0x44u8; 32] };
        assert_eq!(
            authorize_elevated_request(&session, &mut ledger, &msi, ElevatedResourceRequest::Machine(MachineTarget::ProgramFilesInstallRoot), true),
            Err(Error::Unsafe)
        );
        assert!(authorize_elevated_request(&session, &mut ledger, &msi, ElevatedResourceRequest::Machine(MachineTarget::CompiledProductCode), true).is_ok());
    }
}
