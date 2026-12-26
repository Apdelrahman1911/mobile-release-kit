//! Conservative owner/DACL and current-primary-token DATA policy. Unknown ACEs
//! are refused, not evaluated with an approximation of Windows Authz semantics.
use super::{AuthorityScope, Error, FileKind, Result, Refusal, AdmissionCheck as C, AdmissionIndex, BUFFER};
use super::decode::{span, u32_at, u64_at};
use std::mem::{offset_of, size_of};
use windows_sys::Win32::{Foundation as F, Security as S, Storage::FileSystem as FS};
use windows_sys::Win32::System::SystemServices as SS;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Sid { bytes: Vec<u8> }
impl Sid {
    pub fn bytes(&self) -> &[u8] { &self.bytes }
    #[cfg(feature = "qualification-result")]
    pub(crate) fn inert_empty() -> Self { Self { bytes: Vec::new() } }
    fn is(&self, authority: u8, sub: &[u32]) -> bool {
        self.bytes.len() == 8 + sub.len() * 4 && self.bytes[0] == 1 && self.bytes[1] as usize == sub.len()
            && self.bytes[2..8] == [0, 0, 0, 0, 0, authority]
            && sub.iter().enumerate().all(|(i, n)| u32_at(&self.bytes, 8 + i * 4) == Ok(*n))
    }
    fn trusted(&self) -> bool {
        self.is(5, &[18]) || self.is(5, &[32, 544]) || self.is(5, &[80, 956008885, 3418522649, 1831038044, 1853292631, 2271478464])
    }
    fn account(&self) -> bool {
        self.bytes.len() == 28 && self.bytes[1] == 5 && self.bytes[2..8] == [0, 0, 0, 0, 0, 5]
            && u32_at(&self.bytes, 8) == Ok(21)
    }
}
#[derive(Clone, Copy)]
pub(crate) struct Observed<'a>(Refusal<'a>);
impl<'a> Observed<'a> {
    pub(crate) fn new(trace: Refusal<'a>) -> Self { Self(trace) }
    pub(crate) fn sid_at(self, raw: &[u8], offset: usize, end: usize) -> Result<Sid> {
        let d = super::decode::Observed::new(self.0);
        let head = d.span(raw, offset, 8)?;
        if head[0] != 1 { return Err(self.0.unsafe_at(C::SidRevision)); }
        if head[1] > 15 { return Err(self.0.unsafe_at(C::SidCount)); }
        let length = 8usize.checked_add(head[1] as usize * 4).ok_or(Error::Bounds)?;
        if offset.checked_add(length).ok_or(Error::Bounds)? > end { return Err(self.0.unsafe_at(C::SidExtent)); }
        Ok(Sid { bytes: d.span(raw, offset, length)?.to_vec() })
    }
}
pub(crate) fn sid_at(raw: &[u8], offset: usize, end: usize) -> Result<Sid> { Observed::new(Refusal::none()).sid_at(raw, offset, end) }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AceFact { pub allow: bool, pub flags: u8, pub mask: u32, pub sid: Sid }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecurityFacts { pub owner: Sid, pub control: u16, pub revision: u8, pub aces: Vec<AceFact> }
impl SecurityFacts {
    pub(crate) fn retained_heap_bytes(&self) -> Option<usize> {
        let mut total = self.owner.bytes.capacity()
            .checked_add(self.aces.capacity().checked_mul(size_of::<AceFact>())?)?;
        for ace in &self.aces { total = total.checked_add(ace.sid.bytes.capacity())?; }
        Some(total)
    }
}
#[derive(Clone, Copy)]
enum DescriptorPurpose<'a> { Runtime(FileKind, AuthorityScope), PrivateCredential(&'a Sid) }
impl Observed<'_> {
fn expand(self, mask: u32) -> Result<u32> {
    let generic = F::GENERIC_READ | F::GENERIC_WRITE | F::GENERIC_EXECUTE | F::GENERIC_ALL;
    if mask & !(generic | FS::FILE_ALL_ACCESS) != 0 { return Err(self.0.unsafe_at(C::AceMask)); }
    let mut effective = mask & !generic;
    for (flag, rights) in [(F::GENERIC_READ, FS::FILE_GENERIC_READ), (F::GENERIC_WRITE, FS::FILE_GENERIC_WRITE),
        (F::GENERIC_EXECUTE, FS::FILE_GENERIC_EXECUTE), (F::GENERIC_ALL, FS::FILE_ALL_ACCESS)] {
        if mask & flag != 0 { effective |= rights; }
    }
    Ok(effective)
}
fn ace_rights(self, ace: &AceFact) -> Result<u32> {
    let allowed_flags = S::OBJECT_INHERIT_ACE | S::CONTAINER_INHERIT_ACE | S::NO_PROPAGATE_INHERIT_ACE | S::INHERIT_ONLY_ACE | S::INHERITED_ACE;
    let flags = ace.flags as u32;
    if flags & !allowed_flags != 0 { return Err(self.0.unsafe_at(C::AceFlags)); }
    if flags & (S::NO_PROPAGATE_INHERIT_ACE | S::INHERIT_ONLY_ACE) != 0
        && flags & (S::OBJECT_INHERIT_ACE | S::CONTAINER_INHERIT_ACE) == 0 { return Err(self.0.unsafe_at(C::AceInheritance)); }
    self.expand(ace.mask) // Reject unknown masks even for deny/inherit-only.
}
fn safe_ace(self, ace: &AceFact, kind: FileKind, scope: AuthorityScope) -> Result<()> {
    let effective = self.ace_rights(ace)?;
    if !ace.allow || ace.flags as u32 & S::INHERIT_ONLY_ACE != 0 || ace.sid.trusted() { return Ok(()); }
    let mut dangerous = FS::DELETE | FS::FILE_DELETE_CHILD | FS::WRITE_DAC | FS::WRITE_OWNER
        | FS::FILE_WRITE_EA | FS::FILE_WRITE_ATTRIBUTES;
    if kind == FileKind::File || scope == AuthorityScope::ImmutableVersion {
        dangerous |= FS::FILE_WRITE_DATA | FS::FILE_APPEND_DATA; // directory ADD_FILE/ADD_SUBDIRECTORY
    }
    if effective & dangerous != 0 { Err(self.0.unsafe_at(C::AceDangerousRights)) } else { Ok(()) }
}
fn private_ace(self, ace: &AceFact, user: &Sid) -> Result<()> {
    let effective = self.ace_rights(ace)?;
    if !ace.allow || ace.flags as u32 & S::INHERIT_ONLY_ACE != 0 || ace.sid == *user || ace.sid.trusted() {
        return Ok(());
    }
    // Like ordinary POSIX metadata, these rights disclose no credential content
    // and cannot modify it. Extended-attribute reads are deliberately excluded.
    let metadata_only = FS::READ_CONTROL | FS::SYNCHRONIZE | FS::FILE_READ_ATTRIBUTES;
    if effective & !metadata_only != 0 { Err(self.0.unsafe_at(C::AceDangerousRights)) } else { Ok(()) }
}
}
fn overlap(a: (usize, usize), b: (usize, usize)) -> bool { a.0 < b.1 && b.0 < a.1 }
pub(crate) fn descriptor(raw: &[u8], kind: FileKind, scope: AuthorityScope) -> Result<SecurityFacts> {
    Observed::new(Refusal::none()).descriptor(raw, kind, scope)
}
impl Observed<'_> {
pub(crate) fn descriptor(self, raw: &[u8], kind: FileKind, scope: AuthorityScope) -> Result<SecurityFacts> {
    self.descriptor_for(raw, DescriptorPurpose::Runtime(kind, scope))
}
pub(crate) fn credential_descriptor(self, raw: &[u8], user: &Sid) -> Result<SecurityFacts> {
    self.descriptor_for(raw, DescriptorPurpose::PrivateCredential(user))
}
fn descriptor_for(self, raw: &[u8], purpose: DescriptorPurpose<'_>) -> Result<SecurityFacts> {
    let d = super::decode::Observed::new(self.0);
    if raw.len() > BUFFER || raw.len() < size_of::<S::SECURITY_DESCRIPTOR_RELATIVE>() { return Err(self.0.unsafe_at(C::DescriptorSize)); }
    let header = size_of::<S::SECURITY_DESCRIPTOR_RELATIVE>();
    let revision = raw[offset_of!(S::SECURITY_DESCRIPTOR_RELATIVE, Revision)];
    let control = d.u16_at(raw, offset_of!(S::SECURITY_DESCRIPTOR_RELATIVE, Control))?;
    let known = S::SE_OWNER_DEFAULTED | S::SE_GROUP_DEFAULTED | S::SE_DACL_PRESENT | S::SE_DACL_DEFAULTED
        | S::SE_SACL_PRESENT | S::SE_SACL_DEFAULTED | S::SE_DACL_AUTO_INHERIT_REQ | S::SE_SACL_AUTO_INHERIT_REQ
        | S::SE_DACL_AUTO_INHERITED | S::SE_SACL_AUTO_INHERITED | S::SE_DACL_PROTECTED | S::SE_SACL_PROTECTED | S::SE_SELF_RELATIVE;
    if revision != 1 { return Err(self.0.unsafe_at(C::DescriptorRevision)); }
    if raw[offset_of!(S::SECURITY_DESCRIPTOR_RELATIVE, Sbz1)] != 0 { return Err(self.0.unsafe_at(C::DescriptorReserved)); }
    if control & !known != 0 { return Err(self.0.unsafe_at(C::DescriptorControl)); }
    if control & (S::SE_SELF_RELATIVE | S::SE_DACL_PRESENT) != (S::SE_SELF_RELATIVE | S::SE_DACL_PRESENT) { return Err(self.0.unsafe_at(C::DescriptorRequired)); }
    if d.u32_at(raw, offset_of!(S::SECURITY_DESCRIPTOR_RELATIVE, Sacl))? != 0 { return Err(self.0.unsafe_at(C::DescriptorSacl)); }
    let owner_at = d.u32_at(raw, offset_of!(S::SECURITY_DESCRIPTOR_RELATIVE, Owner))? as usize;
    let acl_at = d.u32_at(raw, offset_of!(S::SECURITY_DESCRIPTOR_RELATIVE, Dacl))? as usize;
    if owner_at < header || owner_at % 4 != 0 { return Err(self.0.unsafe_at(C::OwnerOffset)); }
    if acl_at < header || acl_at % 4 != 0 { return Err(self.0.unsafe_at(C::AclOffset)); }
    let owner = self.sid_at(raw, owner_at, raw.len())?;
    let owner_allowed = match purpose {
        DescriptorPurpose::Runtime(_, _) => owner.trusted(),
        DescriptorPurpose::PrivateCredential(user) => owner == *user,
    };
    if !owner_allowed { return Err(self.0.unsafe_at(C::OwnerTrust)); }
    let acl = d.span(raw, acl_at, size_of::<S::ACL>())?;
    let acl_revision = acl[offset_of!(S::ACL, AclRevision)];
    if !matches!(acl_revision, 2 | 4) { return Err(self.0.unsafe_at(C::AclRevision)); }
    if acl[offset_of!(S::ACL, Sbz1)] != 0 || d.u16_at(acl, offset_of!(S::ACL, Sbz2))? != 0 { return Err(self.0.unsafe_at(C::AclReserved)); }
    let size = d.u16_at(acl, offset_of!(S::ACL, AclSize))? as usize;
    let count = d.u16_at(acl, offset_of!(S::ACL, AceCount))? as usize;
    if size < size_of::<S::ACL>() || size % 4 != 0 { return Err(self.0.unsafe_at(C::AclSize)); }
    if count > 2048 { return Err(self.0.unsafe_at(C::AclCount)); }
    d.span(raw, acl_at, size)?;
    let acl_end = acl_at.checked_add(size).ok_or(Error::Bounds)?;
    let owner_range = (owner_at, owner_at + owner.bytes.len());
    if overlap(owner_range, (acl_at, acl_end)) { return Err(self.0.unsafe_at(C::OwnerAclOverlap)); }
    let group_at = d.u32_at(raw, offset_of!(S::SECURITY_DESCRIPTOR_RELATIVE, Group))? as usize;
    if group_at != 0 {
        if group_at < header || group_at % 4 != 0 { return Err(self.0.unsafe_at(C::GroupOffset)); }
        let group = self.sid_at(raw, group_at, raw.len())?;
        let range = (group_at, group_at + group.bytes.len());
        if overlap(range, (acl_at, acl_end)) || (range != owner_range && overlap(range, owner_range)) { return Err(self.0.unsafe_at(C::GroupOverlap)); }
    }
    let mut aces = Vec::new();
    aces.try_reserve(count).map_err(|_| Error::Bounds)?;
    let mut offset = acl_at + size_of::<S::ACL>();
    for index in 0..count {
        let trace = self.0.index(AdmissionIndex::Ace, index);
        let d = super::decode::Observed::new(trace);
        let observed = Self(trace);
        let head = d.span(raw, offset, size_of::<S::ACE_HEADER>())?;
        let ace_type = head[offset_of!(S::ACE_HEADER, AceType)] as u32;
        // Refuse EVERY unsupported ACE before considering INHERIT_ONLY or allow.
        // WindowsApps package directories attach conditional callback ACEs
        // (WIN://SYSAPPID) to read/execute grants. Only Runtime descriptors
        // admit callback ACEs, and safe_ace still enforces read/execute-only
        // unconditionally (any conditional evaluation can only grant a subset).
        let (allow, callback) = match ace_type {
            SS::ACCESS_ALLOWED_ACE_TYPE => (true, false),
            SS::ACCESS_DENIED_ACE_TYPE => (false, false),
            SS::ACCESS_ALLOWED_CALLBACK_ACE_TYPE if matches!(purpose, DescriptorPurpose::Runtime(_, _)) => (true, true),
            SS::ACCESS_DENIED_CALLBACK_ACE_TYPE if matches!(purpose, DescriptorPurpose::Runtime(_, _)) => (false, true),
            _ => return Err(trace.unsafe_at(C::AceType)),
        };
        let size = d.u16_at(head, offset_of!(S::ACE_HEADER, AceSize))? as usize;
        let sid_offset = offset_of!(S::ACCESS_ALLOWED_ACE, SidStart);
        let end = offset.checked_add(size).ok_or(Error::Bounds)?;
        if size < sid_offset + 8 || size % 4 != 0 || end > acl_end { return Err(trace.unsafe_at(C::AceSize)); }
        let sid = observed.sid_at(raw, offset + sid_offset, end)?;
        let sid_end = offset.checked_add(sid_offset).and_then(|n| n.checked_add(sid.bytes.len())).ok_or(Error::Bounds)?;
        if (!callback && sid_end != end) || (callback && sid_end > end) { return Err(trace.unsafe_at(C::AceSidSize)); }
        let ace = AceFact { allow, flags: head[offset_of!(S::ACE_HEADER, AceFlags)],
            mask: d.u32_at(raw, offset + offset_of!(S::ACCESS_ALLOWED_ACE, Mask))?, sid };
        match purpose {
            DescriptorPurpose::Runtime(kind, scope) => observed.safe_ace(&ace, kind, scope)?,
            DescriptorPurpose::PrivateCredential(user) => observed.private_ace(&ace, user)?,
        }
        aces.push(ace); offset = end;
    }
    // Remaining bytes belong to ACL free space, not implicit extra ACEs. The
    // caller retains actual inheritance/defaulted/control facts and every ACE.
    Ok(SecurityFacts { owner, control, revision: acl_revision, aces })
}
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TokenIdentity { pub token_id: u64, pub authentication_id: u64, pub modified_id: u64, pub groups: u32, pub privileges: u32 }
pub(crate) fn statistics(raw: &[u8]) -> Result<TokenIdentity> { Observed::new(Refusal::none()).statistics(raw) }
impl Observed<'_> {
pub(crate) fn statistics(self, raw: &[u8]) -> Result<TokenIdentity> {
    let d = super::decode::Observed::new(self.0);
    if raw.len() != size_of::<S::TOKEN_STATISTICS>() { return Err(self.0.unsafe_at(C::StatisticsSize)); }
    if d.u32_at(raw, offset_of!(S::TOKEN_STATISTICS, TokenType))? != S::TokenPrimary as u32 { return Err(self.0.unsafe_at(C::StatisticsType)); }
    let groups = d.u32_at(raw, offset_of!(S::TOKEN_STATISTICS, GroupCount))?;
    let privileges = d.u32_at(raw, offset_of!(S::TOKEN_STATISTICS, PrivilegeCount))?;
    if groups > 256 { return Err(self.0.unsafe_at(C::StatisticsGroups)); }
    if privileges > 64 { return Err(self.0.unsafe_at(C::StatisticsPrivileges)); }
    Ok(TokenIdentity { token_id: d.u64_at(raw, offset_of!(S::TOKEN_STATISTICS, TokenId))?,
        authentication_id: d.u64_at(raw, offset_of!(S::TOKEN_STATISTICS, AuthenticationId))?,
        modified_id: d.u64_at(raw, offset_of!(S::TOKEN_STATISTICS, ModifiedId))?, groups, privileges })
}
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupFact { pub sid: Sid, pub attributes: u32 }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TokenFacts { pub identity: TokenIdentity, pub user: Sid, pub elevation_type: u32, pub groups: Vec<GroupFact>, pub privileges: Vec<(u64, u32)> }
fn pointed_sid(raw: &[u8], field: usize, minimum: usize) -> Result<Sid> {
    let pointer = usize::try_from(u64_at(raw, field)?).map_err(|_| Error::Unsafe)?;
    let offset = pointer.checked_sub(raw.as_ptr() as usize).ok_or(Error::Unsafe)?;
    if offset < minimum || offset % 4 != 0 { return Err(Error::Unsafe); }
    sid_at(raw, offset, raw.len()) // never dereference an unvalidated native pointer
}
fn groups(raw: &[u8], count: u32) -> Result<Vec<GroupFact>> {
    let header = offset_of!(S::TOKEN_GROUPS, Groups);
    if raw.len() > BUFFER || u32_at(raw, offset_of!(S::TOKEN_GROUPS, GroupCount))? != count || count > 256 { return Err(Error::Unsafe); }
    let extent = header.checked_add(count as usize * size_of::<S::SID_AND_ATTRIBUTES>()).ok_or(Error::Bounds)?;
    span(raw, 0, extent)?;
    let known = (SS::SE_GROUP_MANDATORY | SS::SE_GROUP_ENABLED_BY_DEFAULT | SS::SE_GROUP_ENABLED | SS::SE_GROUP_OWNER
        | SS::SE_GROUP_USE_FOR_DENY_ONLY | SS::SE_GROUP_INTEGRITY | SS::SE_GROUP_INTEGRITY_ENABLED | SS::SE_GROUP_RESOURCE | SS::SE_GROUP_LOGON_ID) as u32;
    let mut result = Vec::new();
    for i in 0..count as usize {
        let base = header + i * size_of::<S::SID_AND_ATTRIBUTES>();
        let sid = pointed_sid(raw, base + offset_of!(S::SID_AND_ATTRIBUTES, Sid), extent)?;
        let attributes = u32_at(raw, base + offset_of!(S::SID_AND_ATTRIBUTES, Attributes))?;
        if attributes & !known != 0 || attributes & SS::SE_GROUP_USE_FOR_DENY_ONLY as u32 != 0 && attributes & SS::SE_GROUP_ENABLED as u32 != 0 { return Err(Error::Unsafe); }
        // A merely disabled trusted group may be enableable. All such groups,
        // not just Administrators, must be deny-only in this ordinary profile.
        if sid.trusted() && (attributes & SS::SE_GROUP_ENABLED as u32 != 0
            || attributes & SS::SE_GROUP_USE_FOR_DENY_ONLY as u32 == 0) { return Err(Error::Unsafe); }
        result.push(GroupFact { sid, attributes });
    }
    Ok(result)
}
pub(crate) fn privileges(raw: &[u8], count: u32, allowed: &[u64; 5]) -> Result<Vec<(u64, u32)>> {
    let header = offset_of!(S::TOKEN_PRIVILEGES, Privileges);
    let element = size_of::<S::LUID_AND_ATTRIBUTES>();
    if count > 64 || raw.len() != header + count as usize * element
        || u32_at(raw, offset_of!(S::TOKEN_PRIVILEGES, PrivilegeCount))? != count { return Err(Error::Unsafe); }
    let mut result = Vec::new();
    for i in 0..count as usize {
        let at = header + i * element;
        let luid = u64_at(raw, at + offset_of!(S::LUID_AND_ATTRIBUTES, Luid))?;
        let attributes = u32_at(raw, at + offset_of!(S::LUID_AND_ATTRIBUTES, Attributes))?;
        // Presence matters: a disabled unapproved privilege may still be enabled.
        if !allowed.contains(&luid) || result.iter().any(|(prior, _)| *prior == luid)
            || attributes & !(S::SE_PRIVILEGE_ENABLED | S::SE_PRIVILEGE_ENABLED_BY_DEFAULT | S::SE_PRIVILEGE_USED_FOR_ACCESS) != 0 { return Err(Error::Unsafe); }
        result.push((luid, attributes));
    }
    Ok(result)
}
#[allow(clippy::too_many_arguments)]
pub(crate) fn token_facts(identity: TokenIdentity, token_type: u32, elevated: u32, elevation_type: u32,
    ui_access: u32, virtualization: u32, user: &[u8], integrity: &[u8], group_bytes: &[u8], privilege_bytes: &[u8], allowed: &[u64; 5]) -> Result<TokenFacts> {
    if [user.len(), integrity.len(), group_bytes.len(), privilege_bytes.len()].iter().any(|n| *n > BUFFER)
        || token_type != S::TokenPrimary as u32 || elevated != 0 || ui_access != 0 || virtualization != 0
        || ![S::TokenElevationTypeDefault as u32, S::TokenElevationTypeLimited as u32].contains(&elevation_type)
        || user.len() < size_of::<S::TOKEN_USER>() || integrity.len() < size_of::<S::TOKEN_MANDATORY_LABEL>() { return Err(Error::Unsafe); }
    let user_sid = pointed_sid(user, offset_of!(S::TOKEN_USER, User) + offset_of!(S::SID_AND_ATTRIBUTES, Sid), size_of::<S::TOKEN_USER>())?;
    if !user_sid.account() || u32_at(user, offset_of!(S::TOKEN_USER, User) + offset_of!(S::SID_AND_ATTRIBUTES, Attributes))? != 0 { return Err(Error::Unsafe); }
    let label = pointed_sid(integrity, offset_of!(S::TOKEN_MANDATORY_LABEL, Label) + offset_of!(S::SID_AND_ATTRIBUTES, Sid), size_of::<S::TOKEN_MANDATORY_LABEL>())?;
    let attributes = u32_at(integrity, offset_of!(S::TOKEN_MANDATORY_LABEL, Label) + offset_of!(S::SID_AND_ATTRIBUTES, Attributes))?;
    if !label.is(16, &[8192]) || attributes != (SS::SE_GROUP_INTEGRITY | SS::SE_GROUP_INTEGRITY_ENABLED) as u32 { return Err(Error::Unsafe); }
    Ok(TokenFacts { identity, user: user_sid, elevation_type, groups: groups(group_bytes, identity.groups)?,
        privileges: privileges(privilege_bytes, identity.privileges, allowed)? })
}

#[cfg(test)]
mod credential_tests {
    use super::*;
    fn sid(authority: u8, sub: &[u32]) -> Sid {
        let mut bytes = vec![1, sub.len() as u8, 0, 0, 0, 0, 0, authority];
        for value in sub { bytes.extend_from_slice(&value.to_le_bytes()); }
        sid_at(&bytes, 0, bytes.len()).unwrap()
    }
    fn account() -> Sid { sid(5, &[21, 11, 22, 33, 1001]) }
    fn descriptor_bytes(owner: &Sid, aces: &[(bool, u8, u32, Sid)]) -> Vec<u8> {
        let header = size_of::<S::SECURITY_DESCRIPTOR_RELATIVE>();
        let acl_at = header + owner.bytes.len();
        let acl_size = size_of::<S::ACL>() + aces.iter().map(|ace| 8 + ace.3.bytes.len()).sum::<usize>();
        let mut raw = vec![0u8; acl_at + acl_size];
        raw[0] = 1;
        raw[2..4].copy_from_slice(&(S::SE_SELF_RELATIVE | S::SE_DACL_PRESENT).to_le_bytes());
        raw[4..8].copy_from_slice(&(header as u32).to_le_bytes());
        raw[16..20].copy_from_slice(&(acl_at as u32).to_le_bytes());
        raw[header..acl_at].copy_from_slice(&owner.bytes);
        raw[acl_at] = 2;
        raw[acl_at + 2..acl_at + 4].copy_from_slice(&(acl_size as u16).to_le_bytes());
        raw[acl_at + 4..acl_at + 6].copy_from_slice(&(aces.len() as u16).to_le_bytes());
        let mut offset = acl_at + size_of::<S::ACL>();
        for (allow, flags, mask, sid) in aces {
            let size = 8 + sid.bytes.len();
            raw[offset] = if *allow { SS::ACCESS_ALLOWED_ACE_TYPE as u8 } else { SS::ACCESS_DENIED_ACE_TYPE as u8 };
            raw[offset + 1] = *flags;
            raw[offset + 2..offset + 4].copy_from_slice(&(size as u16).to_le_bytes());
            raw[offset + 4..offset + 8].copy_from_slice(&mask.to_le_bytes());
            raw[offset + 8..offset + size].copy_from_slice(&sid.bytes);
            offset += size;
        }
        raw
    }
    fn private(raw: &[u8], user: &Sid) -> Result<SecurityFacts> {
        Observed::new(Refusal::none()).credential_descriptor(raw, user)
    }
    #[test]
    fn credential_owner_policy_does_not_relax_immutable_runtime_policy() {
        let user = account(); let system = sid(5, &[18]);
        let raw = descriptor_bytes(&user, &[(true, 0, FS::FILE_ALL_ACCESS, user.clone()),
            (true, 0, FS::FILE_ALL_ACCESS, system.clone())]);
        assert!(private(&raw, &user).is_ok());
        assert!(descriptor(&raw, FileKind::File, AuthorityScope::ImmutableVersion).is_err());
        let raw = descriptor_bytes(&system, &[(true, 0, FS::FILE_GENERIC_READ, user.clone())]);
        assert!(descriptor(&raw, FileKind::File, AuthorityScope::ImmutableVersion).is_ok());
        assert!(private(&raw, &user).is_err());
        assert!(private(&descriptor_bytes(&user, &[]), &sid(5, &[21, 11, 22, 33, 1002])).is_err());
    }
    #[test]
    fn private_acl_rejects_foreign_content_and_control_even_after_a_deny() {
        let user = account(); let everyone = sid(1, &[0]);
        let harmless = FS::READ_CONTROL | FS::SYNCHRONIZE | FS::FILE_READ_ATTRIBUTES;
        assert!(private(&descriptor_bytes(&user, &[(true, 0, harmless, everyone.clone())]), &user).is_ok());
        for right in [FS::FILE_READ_DATA, FS::FILE_READ_EA, FS::FILE_WRITE_DATA, FS::FILE_APPEND_DATA,
            FS::FILE_WRITE_EA, FS::FILE_EXECUTE, FS::FILE_DELETE_CHILD, FS::FILE_WRITE_ATTRIBUTES,
            FS::DELETE, FS::WRITE_DAC, FS::WRITE_OWNER, F::GENERIC_READ, F::GENERIC_WRITE, F::GENERIC_EXECUTE, F::GENERIC_ALL] {
            let raw = descriptor_bytes(&user, &[(false, 0, right, everyone.clone()), (true, 0, right, everyone.clone())]);
            assert!(private(&raw, &user).is_err(), "foreign right {right:x}");
        }
    }
    #[test]
    fn private_acl_still_checks_unsupported_deny_and_inherit_only_records() {
        let user = account(); let everyone = sid(1, &[0]);
        let inherited = (S::OBJECT_INHERIT_ACE | S::INHERIT_ONLY_ACE) as u8;
        assert!(private(&descriptor_bytes(&user, &[(true, inherited, FS::FILE_ALL_ACCESS, everyone.clone())]), &user).is_ok());
        for (allow, flags, mask) in [(false, 0, 0x02000000), (true, inherited, 0x02000000), (false, 0x80, 0)] {
            assert!(private(&descriptor_bytes(&user, &[(allow, flags, mask, everyone.clone())]), &user).is_err());
        }
        let mut raw = descriptor_bytes(&user, &[(false, inherited, 0, everyone)]);
        let ace = size_of::<S::SECURITY_DESCRIPTOR_RELATIVE>() + user.bytes.len() + size_of::<S::ACL>();
        raw[ace] = SS::ACCESS_ALLOWED_OBJECT_ACE_TYPE as u8;
        assert!(private(&raw, &user).is_err());
        let mut no_dacl = descriptor_bytes(&user, &[]);
        no_dacl[16..20].fill(0); assert!(private(&no_dacl, &user).is_err());
    }
    #[test]
    fn security_retention_accounts_for_ace_and_sid_capacities() {
        let user = account();
        let facts = private(&descriptor_bytes(&user, &[(true, 0, FS::FILE_ALL_ACCESS, user.clone())]), &user).unwrap();
        assert_eq!(facts.retained_heap_bytes(), Some(facts.owner.bytes.capacity()
            + facts.aces.capacity() * size_of::<AceFact>() + facts.aces[0].sid.bytes.capacity()));
    }
}

#[cfg(test)]
mod token_boundary_tests {
    use super::*;

    const ALLOWED_PRIVS: [u64; 5] = [19, 23, 25, 33, 34];

    fn make_sid(authority: u8, sub: &[u32]) -> Sid {
        let mut bytes = vec![1, sub.len() as u8, 0, 0, 0, 0, 0, authority];
        for value in sub {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        match sid_at(&bytes, 0, bytes.len()) {
            Ok(parsed) => parsed,
            Err(_) => panic!("valid test SID failed to parse"),
        }
    }

    fn ordinary_user() -> Sid { make_sid(5, &[21, 11, 22, 33, 1001]) }
    fn system_sid() -> Sid { make_sid(5, &[18]) }
    fn admins_sid() -> Sid { make_sid(5, &[32, 544]) }
    fn trusted_installer_sid() -> Sid {
        make_sid(5, &[80, 956008885, 3418522649, 1831038044, 1853292631, 2271478464])
    }
    fn users_sid() -> Sid { make_sid(5, &[32, 545]) }
    fn medium_il() -> Sid { make_sid(16, &[8192]) }
    fn high_il() -> Sid { make_sid(16, &[12288]) }
    fn system_il() -> Sid { make_sid(16, &[16384]) }

    fn aligned_len(value: usize) -> usize { (value + 3) & !3 }

    fn build_single_sid_struct(header_size: usize, sid_field: usize, attr_field: usize, sid: &Sid, attributes: u32) -> Vec<u8> {
        let sid_offset = aligned_len(header_size);
        let mut raw = vec![0u8; sid_offset + sid.bytes.len()];
        raw[sid_offset..sid_offset + sid.bytes.len()].copy_from_slice(&sid.bytes);
        let ptr = (raw.as_ptr() as usize + sid_offset) as u64;
        raw[sid_field..sid_field + 8].copy_from_slice(&ptr.to_le_bytes());
        raw[attr_field..attr_field + 4].copy_from_slice(&attributes.to_le_bytes());
        raw
    }

    fn token_user_buf(sid: &Sid, attributes: u32) -> Vec<u8> {
        build_single_sid_struct(
            size_of::<S::TOKEN_USER>(),
            offset_of!(S::TOKEN_USER, User) + offset_of!(S::SID_AND_ATTRIBUTES, Sid),
            offset_of!(S::TOKEN_USER, User) + offset_of!(S::SID_AND_ATTRIBUTES, Attributes),
            sid,
            attributes,
        )
    }

    fn token_integrity_buf(sid: &Sid, attributes: u32) -> Vec<u8> {
        build_single_sid_struct(
            size_of::<S::TOKEN_MANDATORY_LABEL>(),
            offset_of!(S::TOKEN_MANDATORY_LABEL, Label) + offset_of!(S::SID_AND_ATTRIBUTES, Sid),
            offset_of!(S::TOKEN_MANDATORY_LABEL, Label) + offset_of!(S::SID_AND_ATTRIBUTES, Attributes),
            sid,
            attributes,
        )
    }

    fn token_groups_buf(entries: &[(Sid, u32)]) -> Vec<u8> {
        let header = offset_of!(S::TOKEN_GROUPS, Groups);
        let extent = aligned_len(header + entries.len() * size_of::<S::SID_AND_ATTRIBUTES>());
        let total = extent + entries.iter().map(|(s, _)| aligned_len(s.bytes.len())).sum::<usize>();
        let mut raw = vec![0u8; total];
        raw[offset_of!(S::TOKEN_GROUPS, GroupCount)..offset_of!(S::TOKEN_GROUPS, GroupCount) + 4]
            .copy_from_slice(&(entries.len() as u32).to_le_bytes());
        let mut cursor = extent;
        for (i, (sid, attrs)) in entries.iter().enumerate() {
            raw[cursor..cursor + sid.bytes.len()].copy_from_slice(&sid.bytes);
            let ptr = (raw.as_ptr() as usize + cursor) as u64;
            let base = header + i * size_of::<S::SID_AND_ATTRIBUTES>();
            raw[base + offset_of!(S::SID_AND_ATTRIBUTES, Sid)..base + offset_of!(S::SID_AND_ATTRIBUTES, Sid) + 8]
                .copy_from_slice(&ptr.to_le_bytes());
            raw[base + offset_of!(S::SID_AND_ATTRIBUTES, Attributes)..base + offset_of!(S::SID_AND_ATTRIBUTES, Attributes) + 4]
                .copy_from_slice(&attrs.to_le_bytes());
            cursor += aligned_len(sid.bytes.len());
        }
        raw
    }

    fn token_privileges_buf(entries: &[(u64, u32)]) -> Vec<u8> {
        let header = offset_of!(S::TOKEN_PRIVILEGES, Privileges);
        let step = size_of::<S::LUID_AND_ATTRIBUTES>();
        let mut raw = vec![0u8; header + entries.len() * step];
        raw[offset_of!(S::TOKEN_PRIVILEGES, PrivilegeCount)..offset_of!(S::TOKEN_PRIVILEGES, PrivilegeCount) + 4]
            .copy_from_slice(&(entries.len() as u32).to_le_bytes());
        for (i, (luid, attrs)) in entries.iter().enumerate() {
            let at = header + i * step;
            raw[at + offset_of!(S::LUID_AND_ATTRIBUTES, Luid)..at + offset_of!(S::LUID_AND_ATTRIBUTES, Luid) + 8]
                .copy_from_slice(&luid.to_le_bytes());
            raw[at + offset_of!(S::LUID_AND_ATTRIBUTES, Attributes)..at + offset_of!(S::LUID_AND_ATTRIBUTES, Attributes) + 4]
                .copy_from_slice(&attrs.to_le_bytes());
        }
        raw
    }

    fn base_identity(group_count: u32, priv_count: u32) -> TokenIdentity {
        TokenIdentity { token_id: 101, authentication_id: 202, modified_id: 303, groups: group_count, privileges: priv_count }
    }

    fn descriptor_bytes(owner: &Sid, aces: &[(bool, u8, u32, Sid)]) -> Vec<u8> {
        let header = size_of::<S::SECURITY_DESCRIPTOR_RELATIVE>();
        let acl_at = header + owner.bytes.len();
        let acl_size = size_of::<S::ACL>() + aces.iter().map(|ace| 8 + ace.3.bytes.len()).sum::<usize>();
        let mut raw = vec![0u8; acl_at + acl_size];
        raw[0] = 1;
        raw[2..4].copy_from_slice(&(S::SE_SELF_RELATIVE | S::SE_DACL_PRESENT).to_le_bytes());
        raw[4..8].copy_from_slice(&(header as u32).to_le_bytes());
        raw[16..20].copy_from_slice(&(acl_at as u32).to_le_bytes());
        raw[header..acl_at].copy_from_slice(&owner.bytes);
        raw[acl_at] = 2;
        raw[acl_at + 2..acl_at + 4].copy_from_slice(&(acl_size as u16).to_le_bytes());
        raw[acl_at + 4..acl_at + 6].copy_from_slice(&(aces.len() as u16).to_le_bytes());
        let mut offset = acl_at + size_of::<S::ACL>();
        for (allow, flags, mask, sid) in aces {
            let size = 8 + sid.bytes.len();
            raw[offset] = if *allow { SS::ACCESS_ALLOWED_ACE_TYPE as u8 } else { SS::ACCESS_DENIED_ACE_TYPE as u8 };
            raw[offset + 1] = *flags;
            raw[offset + 2..offset + 4].copy_from_slice(&(size as u16).to_le_bytes());
            raw[offset + 4..offset + 8].copy_from_slice(&mask.to_le_bytes());
            raw[offset + 8..offset + size].copy_from_slice(&sid.bytes);
            offset += size;
        }
        raw
    }

    #[test]
    fn ordinary_medium_il_token_is_admitted() {
        let user = token_user_buf(&ordinary_user(), 0);
        let il_attrs = (SS::SE_GROUP_INTEGRITY | SS::SE_GROUP_INTEGRITY_ENABLED) as u32;
        let integrity = token_integrity_buf(&medium_il(), il_attrs);
        let groups = token_groups_buf(&[
            (users_sid(), (SS::SE_GROUP_MANDATORY | SS::SE_GROUP_ENABLED) as u32),
            (admins_sid(), SS::SE_GROUP_USE_FOR_DENY_ONLY as u32),
        ]);
        let privs = token_privileges_buf(&[
            (ALLOWED_PRIVS[0], S::SE_PRIVILEGE_ENABLED),
            (ALLOWED_PRIVS[1], 0),
        ]);
        let result = token_facts(
            base_identity(2, 2),
            S::TokenPrimary as u32,
            0,
            S::TokenElevationTypeLimited as u32,
            0,
            0,
            &user,
            &integrity,
            &groups,
            &privs,
            &ALLOWED_PRIVS,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn elevated_high_il_system_and_impersonation_tokens_are_refused() {
        let user = token_user_buf(&ordinary_user(), 0);
        let system_user = token_user_buf(&system_sid(), 0);
        let il_attrs = (SS::SE_GROUP_INTEGRITY | SS::SE_GROUP_INTEGRITY_ENABLED) as u32;
        let med = token_integrity_buf(&medium_il(), il_attrs);
        let high = token_integrity_buf(&high_il(), il_attrs);
        let sys_il = token_integrity_buf(&system_il(), il_attrs);
        let groups = token_groups_buf(&[(users_sid(), SS::SE_GROUP_ENABLED as u32)]);
        let privs = token_privileges_buf(&[(ALLOWED_PRIVS[0], S::SE_PRIVILEGE_ENABLED)]);

        // Elevated == 1 must refuse
        assert_eq!(
            token_facts(base_identity(1, 1), S::TokenPrimary as u32, 1, S::TokenElevationTypeLimited as u32, 0, 0, &user, &med, &groups, &privs, &ALLOWED_PRIVS),
            Err(Error::Unsafe)
        );
        // TokenElevationTypeFull must refuse
        assert_eq!(
            token_facts(base_identity(1, 1), S::TokenPrimary as u32, 0, S::TokenElevationTypeFull as u32, 0, 0, &user, &med, &groups, &privs, &ALLOWED_PRIVS),
            Err(Error::Unsafe)
        );
        // High IL and System IL must refuse
        assert_eq!(
            token_facts(base_identity(1, 1), S::TokenPrimary as u32, 0, S::TokenElevationTypeLimited as u32, 0, 0, &user, &high, &groups, &privs, &ALLOWED_PRIVS),
            Err(Error::Unsafe)
        );
        assert_eq!(
            token_facts(base_identity(1, 1), S::TokenPrimary as u32, 0, S::TokenElevationTypeDefault as u32, 0, 0, &user, &sys_il, &groups, &privs, &ALLOWED_PRIVS),
            Err(Error::Unsafe)
        );
        // NT AUTHORITY\SYSTEM user SID must refuse
        assert_eq!(
            token_facts(base_identity(1, 1), S::TokenPrimary as u32, 0, S::TokenElevationTypeDefault as u32, 0, 0, &system_user, &med, &groups, &privs, &ALLOWED_PRIVS),
            Err(Error::Unsafe)
        );
        // Impersonation token must refuse
        assert_eq!(
            token_facts(base_identity(1, 1), S::TokenImpersonation as u32, 0, S::TokenElevationTypeLimited as u32, 0, 0, &user, &med, &groups, &privs, &ALLOWED_PRIVS),
            Err(Error::Unsafe)
        );
    }

    #[test]
    fn ui_access_virtualization_and_non_deny_only_trusted_groups_are_refused() {
        let user = token_user_buf(&ordinary_user(), 0);
        let il_attrs = (SS::SE_GROUP_INTEGRITY | SS::SE_GROUP_INTEGRITY_ENABLED) as u32;
        let med = token_integrity_buf(&medium_il(), il_attrs);
        let safe_groups = token_groups_buf(&[(users_sid(), SS::SE_GROUP_ENABLED as u32)]);
        let privs = token_privileges_buf(&[(ALLOWED_PRIVS[0], S::SE_PRIVILEGE_ENABLED)]);

        assert_eq!(
            token_facts(base_identity(1, 1), S::TokenPrimary as u32, 0, S::TokenElevationTypeLimited as u32, 1, 0, &user, &med, &safe_groups, &privs, &ALLOWED_PRIVS),
            Err(Error::Unsafe)
        );
        assert_eq!(
            token_facts(base_identity(1, 1), S::TokenPrimary as u32, 0, S::TokenElevationTypeLimited as u32, 0, 1, &user, &med, &safe_groups, &privs, &ALLOWED_PRIVS),
            Err(Error::Unsafe)
        );
        // Enabled Administrators, merely-disabled Administrators (without DENY_ONLY), and enabled TrustedInstaller must all refuse
        for bad_group in [
            (admins_sid(), SS::SE_GROUP_ENABLED as u32),
            (admins_sid(), 0),
            (admins_sid(), (SS::SE_GROUP_USE_FOR_DENY_ONLY | SS::SE_GROUP_ENABLED) as u32),
            (trusted_installer_sid(), SS::SE_GROUP_ENABLED as u32),
            (system_sid(), 0),
        ] {
            let bad = token_groups_buf(&[bad_group]);
            assert_eq!(
                token_facts(base_identity(1, 1), S::TokenPrimary as u32, 0, S::TokenElevationTypeLimited as u32, 0, 0, &user, &med, &bad, &privs, &ALLOWED_PRIVS),
                Err(Error::Unsafe)
            );
        }
    }

    #[test]
    fn unapproved_or_duplicate_privileges_are_refused() {
        let user = token_user_buf(&ordinary_user(), 0);
        let il_attrs = (SS::SE_GROUP_INTEGRITY | SS::SE_GROUP_INTEGRITY_ENABLED) as u32;
        let med = token_integrity_buf(&medium_il(), il_attrs);
        let groups = token_groups_buf(&[(users_sid(), SS::SE_GROUP_ENABLED as u32)]);

        // Unapproved privilege (even disabled) must refuse
        let unapproved = token_privileges_buf(&[(999, 0)]);
        assert_eq!(
            token_facts(base_identity(1, 1), S::TokenPrimary as u32, 0, S::TokenElevationTypeLimited as u32, 0, 0, &user, &med, &groups, &unapproved, &ALLOWED_PRIVS),
            Err(Error::Unsafe)
        );
        // Duplicate allowlisted privilege must refuse
        let duplicate = token_privileges_buf(&[(ALLOWED_PRIVS[0], 0), (ALLOWED_PRIVS[0], 0)]);
        assert_eq!(
            token_facts(base_identity(1, 2), S::TokenPrimary as u32, 0, S::TokenElevationTypeLimited as u32, 0, 0, &user, &med, &groups, &duplicate, &ALLOWED_PRIVS),
            Err(Error::Unsafe)
        );
    }

    #[test]
    fn immutable_runtime_acl_rejects_untrusted_owner_and_mutation_rights() {
        let sys = system_sid();
        let usr = ordinary_user();
        let users = users_sid();

        let valid = descriptor_bytes(&sys, &[
            (true, 0, FS::FILE_ALL_ACCESS, sys.clone()),
            (true, 0, FS::FILE_GENERIC_READ | FS::FILE_GENERIC_EXECUTE, users.clone()),
        ]);
        assert!(descriptor(&valid, FileKind::File, AuthorityScope::ImmutableVersion).is_ok());

        // Ordinary user owner must refuse
        let bad_owner = descriptor_bytes(&usr, &[(true, 0, FS::FILE_GENERIC_READ, users.clone())]);
        assert_eq!(descriptor(&bad_owner, FileKind::File, AuthorityScope::ImmutableVersion), Err(Error::Unsafe));

        // Any write/delete/ACL-control right for non-trusted principal must refuse
        for right in [FS::FILE_WRITE_DATA, FS::FILE_APPEND_DATA, FS::DELETE, FS::WRITE_DAC, FS::WRITE_OWNER, F::GENERIC_WRITE, F::GENERIC_ALL] {
            let bad_ace = descriptor_bytes(&sys, &[
                (true, 0, FS::FILE_ALL_ACCESS, sys.clone()),
                (true, 0, right, users.clone()),
            ]);
            assert_eq!(descriptor(&bad_ace, FileKind::File, AuthorityScope::ImmutableVersion), Err(Error::Unsafe));
        }
    }

    #[test]
    fn msix_callback_aces_require_runtime_scope_and_read_execute_only() {
        let sys = system_sid();
        let usr = ordinary_user();
        let users = users_sid();
        let build_with_callback = |owner: &Sid, ace_type: u8, mask: u32, trustee: &Sid, cond: &[u8]| -> Vec<u8> {
            let cond_padded = (cond.len() + 3) & !3;
            let ace1_len = 8 + sys.bytes().len();
            let ace2_len = 8 + trustee.bytes().len() + cond_padded;
            let acl_len = 8 + ace1_len + ace2_len;
            let owner_off = 20usize;
            let acl_off = owner_off + owner.bytes().len();
            let mut buf = vec![0u8; acl_off + acl_len];
            buf[0] = 1;
            buf[2..4].copy_from_slice(&(S::SE_SELF_RELATIVE | S::SE_DACL_PRESENT | S::SE_DACL_PROTECTED).to_le_bytes());
            buf[4..8].copy_from_slice(&(owner_off as u32).to_le_bytes());
            buf[16..20].copy_from_slice(&(acl_off as u32).to_le_bytes());
            buf[owner_off..owner_off + owner.bytes().len()].copy_from_slice(owner.bytes());
            buf[acl_off] = 4;
            buf[acl_off + 2..acl_off + 4].copy_from_slice(&(acl_len as u16).to_le_bytes());
            buf[acl_off + 4..acl_off + 6].copy_from_slice(&2u16.to_le_bytes());
            let mut off = acl_off + 8;
            buf[off] = SS::ACCESS_ALLOWED_ACE_TYPE as u8;
            buf[off + 2..off + 4].copy_from_slice(&(ace1_len as u16).to_le_bytes());
            buf[off + 4..off + 8].copy_from_slice(&FS::FILE_ALL_ACCESS.to_le_bytes());
            buf[off + 8..off + 8 + sys.bytes().len()].copy_from_slice(sys.bytes());
            off += ace1_len;
            buf[off] = ace_type;
            buf[off + 2..off + 4].copy_from_slice(&(ace2_len as u16).to_le_bytes());
            buf[off + 4..off + 8].copy_from_slice(&mask.to_le_bytes());
            buf[off + 8..off + 8 + trustee.bytes().len()].copy_from_slice(trustee.bytes());
            buf[off + 8 + trustee.bytes().len()..off + 8 + trustee.bytes().len() + cond.len()].copy_from_slice(cond);
            buf
        };
        let cond = b"artx\x00\x00\x00\x00";
        let rx_cb = build_with_callback(&sys, SS::ACCESS_ALLOWED_CALLBACK_ACE_TYPE as u8, FS::FILE_GENERIC_READ | FS::FILE_GENERIC_EXECUTE, &users, cond);
        assert!(descriptor(&rx_cb, FileKind::Directory, AuthorityScope::ImmutableVersion).is_ok());
        let deny_cb = build_with_callback(&sys, SS::ACCESS_DENIED_CALLBACK_ACE_TYPE as u8, FS::FILE_ALL_ACCESS, &users, cond);
        assert!(descriptor(&deny_cb, FileKind::Directory, AuthorityScope::ImmutableVersion).is_ok());
        // Write rights in a callback ACE must still refuse
        let write_cb = build_with_callback(&sys, SS::ACCESS_ALLOWED_CALLBACK_ACE_TYPE as u8, FS::FILE_GENERIC_READ | FS::FILE_WRITE_DATA, &users, cond);
        assert_eq!(descriptor(&write_cb, FileKind::Directory, AuthorityScope::ImmutableVersion), Err(Error::Unsafe));
        // PrivateCredential descriptors must never accept callback ACEs
        let cred_cb = build_with_callback(&usr, SS::ACCESS_ALLOWED_CALLBACK_ACE_TYPE as u8, FS::FILE_GENERIC_READ, &users, cond);
        assert_eq!(Observed::new(Refusal::none()).credential_descriptor(&cred_cb, &usr), Err(Error::Unsafe));
    }
}
