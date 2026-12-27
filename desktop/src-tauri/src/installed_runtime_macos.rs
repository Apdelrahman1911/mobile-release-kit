//! Original Darwin installed-runtime inspection and one-use launch slots.
//! These slots plug into Supervisor/EditOwner; they are not another runner.
//! Protected one-shot installation and original writer finality are separate
//! prerequisites. Hashes or retained descriptors never make writable data safe.
#![forbid(unsafe_code)]
#[path = "github_seal_macos.rs"]
mod github_seal;
pub(crate) use github_seal::{GitHubSealSlots, publisher_bound as github_seal_publisher_bound};
use std::{cell::{Cell, RefCell}, collections::{BTreeMap, BTreeSet}, os::{fd::{AsFd, OwnedFd}, unix::ffi::OsStrExt}, path::{Path, PathBuf}, time::Instant};
use nix::{fcntl::{self, AtFlags, OFlag}, mount::MntFlags, sys::{stat::{self, FileStat, Mode, SFlag}, statfs}, unistd};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use mrk_macos_installed_native as native;
use native::vault_filesystem::{Expected, Failure as SnapshotFailure, Policy, SnapshotBook};
use crate::{error::BridgeError, protocol::{strict_json, PROTOCOL}, runtime::{self, VerifiedRuntime}};

#[path = "github_history_macos.rs"]
mod history_runtime;
pub(crate) use history_runtime::{GitHubHistoryRuntimeSlots,GitHubHistoryInstalledRuntime,
    ProviderNomination as HistoryProviderNomination,SealedHistoryRequest};
#[path = "store_runtime_macos.rs"]
mod store_runtime;
pub(crate) use store_runtime::{StoreRuntimeSlots, StoreRuntimeLoan};
#[cfg(test)]
pub(crate) use history_runtime::history_installed_slot_data_checks;

#[path = "android_toolchain_macos.rs"]
mod android_tools;
pub(crate) const LOCAL_CANDIDATE_ANDROID_FDS:usize=MAC_RUNTIME_FDS+android_tools::LIVE_FDS+crate::android_shared_lease_macos::LIVE_READ_FDS;
// Distinct Execute composition; these are the same independently enforced
// original Store/tool/shared-reader caps, not Android build authority.
pub(crate) const LOCAL_EXECUTE_ORIGINAL_FDS:usize=MAC_RUNTIME_FDS+android_tools::LIVE_FDS+crate::android_shared_lease_macos::LIVE_READ_FDS;

#[path = "macos_runtime_budget.rs"]
mod budget;
#[path = "runtime_inspection_phase.rs"]
mod inspection_phase;
const MAC_RUNTIME_FDS:usize=budget::LIVE_FDS;
pub(crate) use android_tools::AndroidToolchainSlots;
#[cfg(not(feature = "macos-android-registration-helper"))]
#[path = "android_leased_toolchain_macos.rs"]
mod android_leased;
#[cfg(not(feature = "macos-android-registration-helper"))]
pub(crate) use android_leased::{LeasedAndroidToolchainSlots, LeasedAndroidCatalogSlots,
    CatalogMode, CatalogCandidate, CatalogRow, RowCode, admission_issue as android_lease_admission_issue};
#[path = "android_runtime_macos.rs"]
mod android_runtime;
pub(crate) use android_runtime::{AndroidBuildRuntimeSlots, AndroidBuildInstalledRuntime};
#[path = "installation_observation_macos.rs"]
mod installation_observation;
pub(crate) use installation_observation::{InstallationSlots, native_problem as installation_native_problem};
#[cfg(not(feature = "macos-android-registration-helper"))]
pub(crate) use installation_observation::{RemovalProducerAdmission,RemovalCurrent};
#[cfg(not(feature = "macos-android-registration-helper"))]
#[path = "android_fixed_support_macos.rs"]
mod android_fixed_support;
#[cfg(not(feature = "macos-android-registration-helper"))]
pub(crate) use android_fixed_support::{FixedSupportSlots, FixedSupportReview};
#[cfg(not(feature = "macos-android-registration-helper"))]
#[path = "android_registration_source_macos.rs"]
mod android_registration_source;
#[cfg(not(feature = "macos-android-registration-helper"))]
pub(crate) use android_registration_source::{SourceSlots as AndroidRegistrationSourceSlots, SourceReview as AndroidRegistrationSourceReview, PayloadSink as AndroidRegistrationPayloadSink};

/// The full installation inspector and this separately retained fixed identity
/// book are subordinate to one original setup/Register worker and clock. The
/// inspector's consumed result never stands in for these live CF/FD originals.
#[cfg(not(feature = "macos-android-registration-helper"))]
pub(crate) struct AndroidServiceIdentitySlots {
    installation: InstallationSlots, original: Book,
    signing: native::android_service_management::IdentityBook,
    gate: crate::saved_command_owner::AndroidRegistrationWorkGate,
    diagnostic: crate::android_registration_app_protocol::ServiceIdentityDiagnostic,
    entered: bool, checked: bool, closed: bool,
}
#[cfg(not(feature = "macos-android-registration-helper"))]
impl AndroidServiceIdentitySlots {
    // Protected app ancestry, the fixed code group, two install records and
    // six fixed signature paths fit in this book. The full inventory uses the
    // separate InstallationSlots book, which is consumed before this one.
    const FIXED_RECORDS: usize = 64;

    pub(crate) fn new(gate: crate::saved_command_owner::AndroidRegistrationWorkGate) -> Self {
        let mut original=Book::new();original.registration_gate=Some(gate.clone());
        Self { installation:InstallationSlots::new_registered(gate.clone()),original,
            signing:native::android_service_management::IdentityBook::new(),gate,diagnostic:Default::default(),
            entered:false,checked:false,closed:false }
    }
    pub(crate) fn working_reservation_bytes()->Option<usize> {
        // InstallationSlots' bounded128MiB complete inspector reservation is the
        // larger phase. Its actual storage is consumed before the separate
        // fixed identity book allocates its ledger/record parser. Charge the
        // simultaneous inline/control/CF cells and bounded record DATA too.
        installation_observation::CONTROL_RESERVE.checked_add(2*1024*1024)?
            .checked_add(std::mem::size_of::<Self>())?
            .checked_add(native::android_service_management::IdentityBook::project_owned_upper_bound()?)
    }
    fn attempt<T>(&mut self,call:impl FnOnce(&mut Book)->Result<T>)->Result<T> {
        self.attempt_admission(false,call)
    }
    fn attempt_admission<T>(&mut self,recheck:bool,call:impl FnOnce(&mut Book)->Result<T>)->Result<T> {
        let result=call(&mut self.original);let at=Instant::now();
        if let Some((failure,first))=self.original.first_failure(){
            let reason=Self::note_failure(&self.gate,failure,first);
            // Book also imports containing-owner failures. Only these four
            // categories cannot be a normalized external gate first-F.
            if matches!(failure,AdmissionFailure::Native|AdmissionFailure::Ownership|AdmissionFailure::Inventory|AdmissionFailure::Identity){
                self.capture_admission(recheck,failure,reason,first);
            }
        }
        if !self.original.removal_clock_vetoed(){
            if let Err(failure)=&result{
                let reason=Self::note_failure(&self.gate,*failure,at);
                self.capture_admission(recheck,*failure,reason,at);
            }
        }
        result
    }
    fn note_failure(gate:&crate::saved_command_owner::AndroidRegistrationWorkGate,failure:AdmissionFailure,at:Instant)
        ->crate::android_registration_app_protocol::Reason{
        use crate::android_registration_app_protocol::Reason;
        let reason=match failure{AdmissionFailure::Stopped=>Reason::Cancelled,AdmissionFailure::Deadline=>Reason::TimedOut,
            AdmissionFailure::Bounds=>Reason::InputLimit,AdmissionFailure::Unknown|AdmissionFailure::AlreadyUsed=>Reason::CleanupUnknown,
            _=>Reason::SigningUnavailable};
        gate.note(reason,at);reason
    }
    fn capture_admission(&mut self,recheck:bool,failure:AdmissionFailure,reason:crate::android_registration_app_protocol::Reason,at:Instant){
        use crate::android_registration_app_protocol::{ServiceIdentityAdmissionFailure as A,ServiceIdentityFailure as F};
        let admission=match failure{AdmissionFailure::Stopped=>A::Stopped,AdmissionFailure::Deadline=>A::Deadline,
            AdmissionFailure::Bounds=>A::Bounds,AdmissionFailure::Native=>A::Native,AdmissionFailure::Ownership=>A::Ownership,
            AdmissionFailure::Inventory=>A::Inventory,AdmissionFailure::Identity=>A::Identity,
            AdmissionFailure::AlreadyUsed=>A::AlreadyUsed,AdmissionFailure::Unknown=>A::Unknown};
        self.diagnostic.capture(if recheck{F::Recheck{reason:admission}}else{F::FixedPayload{reason:admission}},reason,at);
    }
    fn signing_failure(result:native::android_service_management::IdentityResult,
        custody:native::android_service_management::IdentityCustody)->crate::android_registration_app_protocol::ServiceIdentityFailure{
        use native::android_service_management::{IdentityResult as R,IdentityPhase as P};
        use crate::android_registration_app_protocol::{ServiceIdentityFailure as F,
            ServiceIdentitySigningResult as Result,ServiceIdentitySigningPhase as Phase};
        let result=match result{R::Verified=>Result::Verified,R::Unavailable=>Result::Unavailable,
            R::Refused=>Result::Refused,R::Unknown=>Result::Unknown};
        let phase=match custody.phase{
            Some(P::AllocateCell)=>Some(Phase::AllocateCell),
            Some(P::Inspect(n))=>match n{
                1=>Some(Phase::Inspect1),2=>Some(Phase::Inspect2),3=>Some(Phase::Inspect3),4=>Some(Phase::Inspect4),
                5=>Some(Phase::Inspect5),6=>Some(Phase::Inspect6),7=>Some(Phase::Inspect7),8=>Some(Phase::Inspect8),
                9=>Some(Phase::Inspect9),10=>Some(Phase::Inspect10),11=>Some(Phase::Inspect11),12=>Some(Phase::Inspect12),
                13=>Some(Phase::Inspect13),14=>Some(Phase::Inspect14),15=>Some(Phase::Inspect15),16=>Some(Phase::Inspect16),
                17=>Some(Phase::Inspect17),_=>None,
            },
            _=>None,
        };
        F::NativeSigning{result,phase,native_failed:custody.failed}
    }
    pub(crate) fn diagnostic(&self)->crate::android_registration_app_protocol::ServiceIdentityDiagnostic{self.diagnostic}
    pub(crate) fn capture_recheck_refusal(&mut self,failure:AdmissionFailure,at:Instant){
        self.capture_admission(true,failure,crate::android_registration_app_protocol::Reason::SigningUnavailable,at);
    }
    fn mode(book:&mut Book,index:usize,mode:u16,end:Instant,stop:&watch::Receiver<bool>)->Result<()> {
        book.point(end,stop)?;
        let identity=book.records.get(index).and_then(|record|record.identity).ok_or(AdmissionFailure::Identity)?;
        if identity.uid!=0 || identity.gid!=0 || identity.flags!=0 || identity.mode&0o7777!=mode {
            return Err(AdmissionFailure::Ownership);
        }
        book.installed_attributes(index,end,stop)?;
        book.check_name(index,end,stop)
    }
    fn fixed_payload(&mut self,end:Instant,stop:&watch::Receiver<bool>)->Result<()> {
        use crate::macos_install_record as data;
        self.attempt(|book|book.arm_acl_once(end,stop))?;
        let roles=self.attempt(|book|book.protected_app_with_records(Self::FIXED_RECORDS,end,stop))?;
        let (contents,app,install)=(roles.contents,roles.payload,roles.install);
        self.attempt(|book|Self::mode(book,roles.entry,0o555,end,stop))?;
        self.attempt(|book|Self::mode(book,app,0o555,end,stop))?;
        self.attempt(|book|Self::mode(book,contents,0o555,end,stop))?;
        self.attempt(|book|Self::mode(book,install,0o755,end,stop))?;
        let versions=self.attempt(|book|book.open(Some(install),"versions",true,end,stop))?;
        self.attempt(|book|Self::mode(book,versions,0o755,end,stop))?;
        let release=self.attempt(|book|book.open(Some(versions),crate::macos_install_paths::RELEASE,true,end,stop))?;
        self.attempt(|book|Self::mode(book,release,0o755,end,stop))?;
        let mut read_data=|name:&str,limit:usize|->Result<Vec<u8>> {
            let index=self.attempt(|book|book.open(Some(release),name,false,end,stop))?;
            self.attempt(|book|Self::mode(book,index,0o444,end,stop))?;
            let size=self.original.records[index].identity.and_then(|id|u64::try_from(id.size).ok())
                .filter(|size|*size>0 && *size<=limit as u64).ok_or(AdmissionFailure::Bounds)?;
            self.attempt(|book|book.read(index,size,true,end,stop)).map(|(_,body)|body)
        };
        let descriptor=read_data(data::RECORD_NAME,data::RECORD_LIMIT)?;
        let inventory_bytes=read_data(data::INVENTORY_NAME,data::INVENTORY_LIMIT)?;
        let mut identity=|index:usize|->Result<data::DirectoryIdentity> {
            self.attempt(|book| {
                book.check_name(index,end,stop)?;
                let id=book.records[index].identity.ok_or(AdmissionFailure::Identity)?;
                let uuid=crate::macos_persistent_identity::observe_volume(book.fd(index)?.as_fd()).map_err(native_error)?;
                book.check_name(index,end,stop)?;
                Ok(data::DirectoryIdentity {device:i64::from(id.dev),inode:id.ino,mode:u32::from(id.mode),uid:id.uid,gid:id.gid,
                    flags:id.flags,volume_uuid:Some(uuid)})
            })
        };
        let manifest=option_env!("MRK_BUNDLED_RUNTIME_MANIFEST_SHA256").unwrap_or("");
        let expected=data::Expected {kind:data::Kind::Ordinary,source_commit:option_env!("MRK_MACOS_INSTALL_SOURCE_COMMIT").unwrap_or(""),
            runtime_manifest:manifest,install_root:identity(install)?,release_directory:identity(release)?};
        data::Record::parse_observed_data(&descriptor,&inventory_bytes,&expected).map_err(|_|AdmissionFailure::Inventory)?;
        let inventory=data::Inventory::parse(&inventory_bytes,manifest).map_err(|_|AdmissionFailure::Inventory)?;
        let layout=installed_code_layout()?;
        let index=inventory.index().map_err(|_|AdmissionFailure::Inventory)?;
        index.require_layout(layout).map_err(|_|AdmissionFailure::Inventory)?;
        // Rebind the complete SAME-live fixed facade/image/plist group to the
        // source-bound protected record before Security/framework service entry.
        // The only omission is selected by the compiled observer role above,
        // never inferred from this untrusted inventory.
        for (path,names,mode) in [
            (data::ENTRY_BINARY,&["Contents","MacOS","mrk-macos-entry"][..],0o555),
            (data::APP_BINARY,&["MacOS","mobile-release-kit-desktop"][..],0o555),
            (data::ANDROID_HELPER,&["Helpers","mrk-android-register"][..],0o555),
            (data::DESKTOP_IMAGE,&["Frameworks","libmrk_desktop_image.dylib"][..],0o555),
            (data::RESIDENT_IMAGE,&["Frameworks","libmrk_resident_image.dylib"][..],0o555),
            (data::ANDROID_SERVICE_PLIST,&["Library","LaunchDaemons","dev.mobile-release-kit.desktop.android-register.plist"][..],0o444),
        ] {
            if path==data::DESKTOP_IMAGE && layout==data::CodeLayout::ObserverExecutable {continue;}
            let row=index.files.get(path).ok_or(AdmissionFailure::Inventory)?;
            let mut parent=if path==data::ENTRY_BINARY {roles.entry}else{contents};
            for (position,name) in names.iter().enumerate() {
                let directory=position+1<names.len();
                parent=self.attempt(|book|book.open(Some(parent),name,directory,end,stop))?;
                self.attempt(|book|Self::mode(book,parent,if directory{0o555}else{mode},end,stop))?;
            }
            let collect=path==data::ANDROID_SERVICE_PLIST;
            let (hash,body)=self.attempt(|book|book.read(parent,row.size,collect,end,stop))?;
            if hash!=row.sha256 || row.executable!=(mode==0o555)
                || collect && body!=include_bytes!("../../macos-installed-inputs/dev.mobile-release-kit.desktop.android-register.plist") {
                return Err(AdmissionFailure::Inventory);
            }
        }
        if self.original.records.capacity()>Self::FIXED_RECORDS{return Err(AdmissionFailure::Bounds);}
        self.recheck_admission(false,end,stop)
    }
    pub(crate) fn check_once(&mut self,end:Instant,stop:&watch::Receiver<bool>)->Result<()> {
        use native::android_service_management as management;
        if self.entered || self.closed{return Err(AdmissionFailure::AlreadyUsed);}
        self.entered=true;
        if !management::signing_profile_configured(){
            let at=Instant::now();let reason=crate::android_registration_app_protocol::Reason::SigningUnavailable;
            self.gate.note(reason,at);
            self.diagnostic.capture(crate::android_registration_app_protocol::ServiceIdentityFailure::Profile,reason,at);
            return Err(AdmissionFailure::Inventory);
        }
        let gate=self.gate.clone();
        let diagnostic=&mut self.diagnostic;
        let result=self.installation.run(end,stop,&mut |why,at|{
            use crate::installation::CheckReason as Problem;
            let reason=match why {Problem::CleanupUnknown=>crate::android_registration_app_protocol::Reason::CleanupUnknown,
                Problem::Deadline=>crate::android_registration_app_protocol::Reason::TimedOut,
                Problem::Cancelled=>crate::android_registration_app_protocol::Reason::Cancelled,
                _=>crate::android_registration_app_protocol::Reason::SigningUnavailable};
            gate.note(reason,at);
            // Cancel/deadline/Unknown callbacks can be a normalized import
            // of an unrelated containing-owner first-F, not this inspection.
            if reason==crate::android_registration_app_protocol::Reason::SigningUnavailable{
                diagnostic.capture(crate::android_registration_app_protocol::ServiceIdentityFailure::Installation{reason:why},reason,at);
            }
        },&mut |first|if gate.source_has_removal_cutoff(){false}else{gate.source_cleanup_expired(first)},&mut |_,_|{});
        // The removal-bound Book already samples this SAME gate at each
        // cleanup boundary. A duplicate bool callback would erase its typed
        // Parent-only provenance; ordinary registration keeps its old callback.
        if result.is_err(){return Err(if self.installation.settled(){AdmissionFailure::Inventory}else{AdmissionFailure::Unknown});}
        let result=self.fixed_payload(end,stop);let at=Instant::now();
        if let Err(failure)=result{
            if !self.original.removal_clock_vetoed(){
                let reason=Self::note_failure(&self.gate,failure,at);
                self.capture_admission(false,failure,reason,at);
            }
            return Err(failure);
        }
        let parent_veto=Cell::new(false);
        let mut native_failure_at=None;
        let result=self.signing.check_once(&mut |point|{
            // Only an already returned native refusal/allocation may supply
            // native first-F. A Before/gate STOP is not a native-call witness.
            if let management::IdentityCheckpoint::Returned{phase,custody,..}=point{
                if custody.failed || phase==management::IdentityPhase::AllocateCell && custody.cell==management::CellCustody::Absent{
                    if let Some(at)=custody.first_failure{native_failure_at.get_or_insert(at);}
                }
            }
            Self::signing_gate(&gate,point,&parent_veto)
        });
        let signing_failure=Self::signing_failure(result,self.signing.custody());
        if result!=management::IdentityResult::Verified{
            if let Some(at)=native_failure_at{
                self.diagnostic.capture(signing_failure,crate::android_registration_app_protocol::Reason::SigningUnavailable,at);
            }
        }
        match result {
            management::IdentityResult::Verified=>{self.recheck(end,stop)?;self.checked=true;Ok(())},
            management::IdentityResult::Unknown=>{
                if !parent_veto.get(){
                    let at=Instant::now();gate.source_note(AdmissionFailure::Unknown,at);
                    self.diagnostic.capture(signing_failure,crate::android_registration_app_protocol::Reason::CleanupUnknown,at);
                }
                Err(AdmissionFailure::Unknown)
            },
            _=>{
                let at=Instant::now();let reason=crate::android_registration_app_protocol::Reason::SigningUnavailable;
                gate.note(reason,at);self.diagnostic.capture(signing_failure,reason,at);Err(AdmissionFailure::Inventory)
            },
        }
    }
    fn signing_gate(gate:&crate::saved_command_owner::AndroidRegistrationWorkGate,
        point:native::android_service_management::IdentityCheckpoint,parent_veto:&Cell<bool>)->native::android_service_management::Decision {
        use native::android_service_management::{IdentityCheckpoint as Point,Decision};
        let (phase,custody,returned)=match point {Point::Before{phase,custody}=>(phase,custody,None),
            Point::Returned{phase,at,custody}=>(phase,custody,Some(at))};
        if let Some(at)=custody.first_failure{gate.note(crate::android_registration_app_protocol::Reason::SigningUnavailable,at);}
        if custody.unknown{gate.note(crate::android_registration_app_protocol::Reason::CleanupUnknown,
            custody.first_failure.or(returned).unwrap_or_else(Instant::now));}
        let parent=if phase.is_cleanup(){match gate.source_cleanup_verdict(None){
            AppRemovalCleanup::Allowed=>return Decision::Proceed,AppRemovalCleanup::LocalExpired=>return Decision::Unknown,
            AppRemovalCleanup::ParentClock=>true,
        }}else{match gate.source_work_classified(){
            Ok(())=>return Decision::Proceed,
            Err(crate::saved_command_owner::AndroidRegistrationSourceWorkFailure::Local(_))=>return Decision::Stop,
            Err(crate::saved_command_owner::AndroidRegistrationSourceWorkFailure::ParentClock)=>true,
        }};
        // IdentityBook immediately poisons and returns on this Unknown; later
        // settle short-circuits that original, so its derived wrapper timestamp
        // cannot callback as a purported native first-F. Actual custody.first
        // above was imported before this exact veto and is never suppressed.
        if parent && custody.first_failure.is_none(){parent_veto.set(true);}
        Decision::Unknown
    }
    pub(crate) fn recheck(&mut self,end:Instant,stop:&watch::Receiver<bool>)->Result<()> {
        self.recheck_admission(true,end,stop)
    }
    fn recheck_admission(&mut self,recheck:bool,end:Instant,stop:&watch::Receiver<bool>)->Result<()> {
        for index in 0..self.original.records.len() {
            if self.original.records[index].state==State::Owned {
                self.attempt_admission(recheck,|book|book.check_name(index,end,stop)).map_err(|failure|{
                    if recheck&&self.gate.source_has_removal_cutoff(){
                        mrk_macos_installed_native::removal_coordinator::removal_trace(&format!(
                            "app maintenance-identity-recheck=refused slot={index} reason={failure:?} parent_veto={}",
                            self.original.removal_clock_vetoed()));
                    }
                    failure
                })?;
            }
        }
        if self.gate.source_has_removal_cutoff(){self.original.point(end,stop)}else{self.gate.source_work()}
    }
    pub(crate) fn settle(&mut self)->bool {
        if self.closed{return self.settled();}
        let gate=self.gate.clone();
        let parent_veto=Cell::new(false);
        let signing=self.signing.settle(&mut |point|Self::signing_gate(&gate,point,&parent_veto));
        // One signature failure never suppresses independently permitted FD/ACL
        // settlement. Both are retained on the same original if either is unknown.
        let files=self.original.settle(&mut |first|
            if gate.source_has_removal_cutoff(){false}else{gate.source_cleanup_expired(first)})==CloseOutcome::Settled;
        self.closed=true;signing && files && self.settled()
    }
    pub(crate) fn settled(&self)->bool {self.closed && self.installation.settled() && self.original.settled() && self.signing.settled()}
    pub(crate) fn checked(&self)->bool {self.checked && !self.closed}
    pub(crate) fn retained_bytes(&self)->Option<usize>{
        if !self.settled(){return None;}
        std::mem::size_of::<Self>().checked_add(self.original.retained_heap_bytes()?)?
            .checked_add(self.installation.control_bytes()?)
    }
}

#[cfg(all(test,not(feature = "macos-android-registration-helper")))]
#[test]
fn fixed_android_identity_record_capacity_fits_both_settled_maintenance_checks() {
    let record_bytes = std::mem::size_of::<Record>();
    let mut probe = Vec::<Record>::new();
    let mut enabled = Vec::<Record>::new();
    for records in [&mut probe, &mut enabled] {
        records.try_reserve_exact(AndroidServiceIdentitySlots::FIXED_RECORDS).unwrap();
    }
    // The service-enabled path retains both ledgers until the owner's final
    // cut. The old shared reservation exceeded the 2 MiB cap on its own.
    assert!(2 * 8256 * record_bytes > 2 * 1024 * 1024);
    assert!((probe.capacity() + enabled.capacity()) * record_bytes < 32 * 1024);
}

pub(crate) use crate::macos_install_paths::{APP, PROTOCOL_SHA, runtime_root};
struct ProtectedApp { install: usize, entry: usize, payload: usize, contents: usize }
fn installed_code_layout() -> Result<crate::macos_install_record::CodeLayout> {
    use crate::macos_install_record::CodeLayout;
    match (cfg!(feature = "macos-installed-desktop-image"), cfg!(feature = "macos-installed-observation")) {
        (true, false) => Ok(CodeLayout::OrdinaryImage),
        (false, true) => Ok(CodeLayout::ObserverExecutable),
        _ => Err(AdmissionFailure::Inventory),
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdmissionFailure { Stopped, Deadline, Bounds, Native, Ownership, Inventory, Identity, AlreadyUsed, Unknown }
// Public fixed categories only: no path, request, syscall prose or credential.
// Report the returned inspection category without changing its owner/finality.
// The fixed step is appended so an ordinary (stderr-less) launch keeps it.
fn runtime_inspection_error(failure: AdmissionFailure, phase: inspection_phase::Phase) -> BridgeError {
    BridgeError::unavailable(&phase.visible_reason(runtime_inspection_category(failure)))
}
fn runtime_inspection_category(failure: AdmissionFailure) -> &'static str {
    match failure {
        AdmissionFailure::Stopped => "Installed Mac runtime inspection stopped before completion.",
        AdmissionFailure::Deadline => "Installed Mac runtime inspection exceeded its deadline.",
        AdmissionFailure::Bounds => "Installed Mac runtime inspection exceeded its resource limit.",
        AdmissionFailure::Native => "Installed Mac runtime native or data inspection could not finish.",
        AdmissionFailure::Ownership => "Installed Mac runtime ownership or filesystem protections could not be verified.",
        AdmissionFailure::Inventory => "Installed Mac runtime inventory could not be verified.",
        AdmissionFailure::Identity => "Installed Mac runtime original file identity could not be confirmed.",
        AdmissionFailure::AlreadyUsed => "Installed Mac runtime inspection was already used.",
        AdmissionFailure::Unknown => "Installed Mac runtime original custody could not be confirmed.",
    }
}
type Result<T> = std::result::Result<T, AdmissionFailure>;
#[cfg(test)]
#[test]
fn runtime_inspection_error_keeps_category_and_code_and_shows_fixed_step() {
    // #46: the ordinary-launch reason must carry the step without changing the
    // public error code, the exact category sentence or retryability.
    use inspection_phase::Phase;
    let failures = [AdmissionFailure::Stopped, AdmissionFailure::Deadline, AdmissionFailure::Bounds, AdmissionFailure::Native,
        AdmissionFailure::Ownership, AdmissionFailure::Inventory, AdmissionFailure::Identity, AdmissionFailure::AlreadyUsed,
        AdmissionFailure::Unknown];
    for failure in failures {
        let category = runtime_inspection_category(failure);
        let plain = BridgeError::unavailable(category);
        for phase in Phase::ALL {
            let error = runtime_inspection_error(failure, phase);
            assert_eq!((error.code.as_str(), error.retryable), (plain.code.as_str(), plain.retryable));
            assert!(error.message.starts_with(category));
            assert!(error.message.ends_with(&format!(" Inspection step: {}.", phase.code())));
        }
    }
    assert_eq!(runtime_inspection_error(AdmissionFailure::Native, Phase::ProtectedEntryAttributes).message,
        "Installed Mac runtime native or data inspection could not finish. Inspection step: protected-entry-attributes.");
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CloseOutcome { Settled, Unknown }
#[derive(Clone, Copy, PartialEq, Eq)]
enum State { Reserved, Acquiring, Owned, NoHandle, Closing, Closed, Unknown }
#[derive(Clone, Copy, PartialEq, Eq)]
struct Identity { dev: i32, ino: u64, mode: u16, uid: u32, gid: u32, links: u16, size: i64,
    mtime: i64, mtime_ns: i64, ctime: i64, ctime_ns: i64, flags: u32 }
impl Identity {
    fn of(s: &FileStat) -> Self { Self { dev: s.st_dev, ino: s.st_ino, mode: s.st_mode, uid: s.st_uid, gid: s.st_gid,
        links: s.st_nlink, size: s.st_size, mtime: s.st_mtime, mtime_ns: s.st_mtime_nsec, ctime: s.st_ctime, ctime_ns: s.st_ctime_nsec, flags: s.st_flags } }
    fn acl_expected(self) -> Result<Expected> {
        Ok(Expected { device: u64::try_from(self.dev).map_err(|_| AdmissionFailure::Identity)?, inode: self.ino,
            mode: u32::from(self.mode), owner: self.uid, group: self.gid, flags: self.flags })
    }
    fn opening_ctime_advance(self, observed: Self) -> bool {
        (observed.ctime, observed.ctime_ns) > (self.ctime, self.ctime_ns)
            && Self { ctime: observed.ctime, ctime_ns: observed.ctime_ns, ..self } == observed
    }
}
#[cfg(test)]
#[test]
fn opening_entry_observation_only_allows_forward_ctime() {
    let before = Identity { dev: 7, ino: 8, mode: 0o040555, uid: 0, gid: 0, links: 2,
        size: 96, mtime: 80, mtime_ns: 100, ctime: 80, ctime_ns: 100, flags: 0 };
    let after = Identity { ctime_ns: 101, ..before };
    assert!(before.opening_ctime_advance(after));
    assert!(before.opening_ctime_advance(Identity { ctime: 81, ctime_ns: 0, ..before }));
    assert!(!before.opening_ctime_advance(before));
    assert!(!after.opening_ctime_advance(before));
    for changed in [
        Identity { dev: 9, ..after }, Identity { ino: 9, ..after },
        Identity { mode: 0o040755, ..after }, Identity { uid: 1, ..after },
        Identity { gid: 1, ..after }, Identity { links: 3, ..after },
        Identity { size: 128, ..after }, Identity { mtime_ns: 101, ..after },
        Identity { flags: 1, ..after },
    ] {
        assert!(!before.opening_ctime_advance(changed));
    }
}
/// Shared removal-only source gate. Its preauth clock DATA can only shorten
/// finite admission, never issue a peer, source or confirmation capability.
#[cfg(not(feature = "macos-android-registration-helper"))]
#[derive(Clone)]
pub(crate) struct AppRemovalWorkGate{original:std::sync::Arc<AppRemovalGateOriginal>}
#[cfg(not(feature = "macos-android-registration-helper"))]
struct AppRemovalGateOriginal {
    clock:std::sync::Arc<native::android_registration::RemovalClock>,work:Instant,hard:Instant,
    first:std::sync::RwLock<Option<(AdmissionFailure,Instant)>>,unknown:std::sync::atomic::AtomicBool,
}
#[cfg(not(feature = "macos-android-registration-helper"))]
enum AppRemovalCut { Local(AdmissionFailure),ParentClock }
#[cfg(not(feature = "macos-android-registration-helper"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AppRemovalCleanup { Allowed,LocalExpired,ParentClock }
#[cfg(not(feature = "macos-android-registration-helper"))]
impl AppRemovalWorkGate {
    pub(crate) fn new(clock:std::sync::Arc<native::android_registration::RemovalClock>)->Option<Self>{
        let work=clock.bridge().earlier_instant_data(clock.uptime_work())?;
        let hard=clock.bridge().earlier_instant_data(clock.uptime_hard())?;
        if work>=hard || Instant::now()>=work || clock.work_sample().is_none(){return None;}
        Some(Self{original:std::sync::Arc::new(AppRemovalGateOriginal{clock,work,hard,
            first:std::sync::RwLock::new(None),unknown:std::sync::atomic::AtomicBool::new(false)})})
    }
    fn cut(&self)->std::result::Result<(),AppRemovalCut>{
        use std::sync::atomic::Ordering;
        // Keep genuine local first-F before a subsequent Parent-only veto.
        let first=self.source_first();let raw=self.original.clock.work_sample();
        if Instant::now()>=self.original.work{self.original.clock.mark_work_stopped();}
        if let Some((failure,_))=first{return Err(AppRemovalCut::Local(failure));}
        if self.original.unknown.load(Ordering::SeqCst){return Err(AppRemovalCut::Local(AdmissionFailure::Unknown));}
        if raw.is_none() || self.original.clock.unknown(){return Err(AppRemovalCut::ParentClock);}
        Ok(())
    }
    pub(crate) fn source_work(&self)->Result<()>{self.cut().map_err(|failure|match failure{
        AppRemovalCut::Local(failure)=>failure,AppRemovalCut::ParentClock=>AdmissionFailure::Unknown})}
    pub(crate) fn source_note(&self,failure:AdmissionFailure,at:Instant){
        use std::sync::atomic::Ordering;
        if at>Instant::now(){self.original.unknown.store(true,Ordering::SeqCst);return;}
        if matches!(failure,AdmissionFailure::Unknown|AdmissionFailure::AlreadyUsed){self.original.unknown.store(true,Ordering::SeqCst);}
        match self.original.first.write(){Ok(mut first)=>*first=earliest_failure(*first,Some((failure,at))),
            Err(_)=>{self.original.unknown.store(true,Ordering::SeqCst);}}
    }
    pub(crate) fn source_first(&self)->Option<(AdmissionFailure,Instant)>{
        match self.original.first.read(){Ok(first)=>*first,Err(_)=>{
            self.original.unknown.store(true,std::sync::atomic::Ordering::SeqCst);None}}
    }
    pub(crate) fn source_parent_vetoed(&self)->bool{self.original.clock.unknown()}
    fn cleanup_cut(&self,first:Option<(AdmissionFailure,Instant)>)->AppRemovalCleanup{
        if let Some((failure,at))=first{self.source_note(failure,at);}
        let first=self.source_first();let unknown=self.original.unknown.load(std::sync::atomic::Ordering::SeqCst);
        // Read same-original local state BEFORE the final actual Parent/UPTIME
        // sample; a known work-stop alone does not disable consuming cleanup.
        let raw=self.original.clock.cleanup_sample();let now=Instant::now();
        Self::cleanup_data(raw.is_some(),unknown,first,now,self.original.hard)
    }
    fn cleanup_data(raw_allowed:bool,local_unknown:bool,first:Option<(AdmissionFailure,Instant)>,now:Instant,hard:Instant)->AppRemovalCleanup{
        let end=match first{Some((_,at))=>match at.checked_add(std::time::Duration::from_secs(10)){
            Some(end)=>end.min(hard),None=>return AppRemovalCleanup::LocalExpired},None=>hard};
        if local_unknown || first.is_some() && now>=end{return AppRemovalCleanup::LocalExpired;}
        if !raw_allowed || now>=end{return AppRemovalCleanup::ParentClock;}
        AppRemovalCleanup::Allowed
    }

    /// One sampled verdict, including its exact provenance. A caller must not
    /// convert ParentClock into a new local Instant failure or infer it from a
    /// later global latch; genuine first-F/consuming-return facts stay separate.
    pub(crate) fn source_cleanup_verdict(&self,first:Option<(AdmissionFailure,Instant)>)->AppRemovalCleanup{
        self.cleanup_cut(first)
    }
    pub(crate) fn source_cleanup_expired(&self,first:Option<(AdmissionFailure,Instant)>)->bool{
        !matches!(self.source_cleanup_verdict(first),AppRemovalCleanup::Allowed)
    }
    pub(crate) fn same_original(&self,other:&Self)->bool{std::sync::Arc::ptr_eq(&self.original,&other.original)}
    pub(crate) fn clock(&self)->&std::sync::Arc<native::android_registration::RemovalClock>{&self.original.clock}
    pub(crate) fn retained_bytes(&self)->Option<usize>{
        std::mem::size_of::<Self>().checked_add(std::mem::size_of::<AppRemovalGateOriginal>())?
            .checked_add(2*std::mem::size_of::<usize>())?
            .checked_add(native::android_registration::RemovalClock::project_owned_upper_bound()?)
    }
}


/// Exact DATA reducer for the two fixed request-directory rosters. It consumes
/// the existing native directory-block format; it never opens/traverses paths.
#[cfg(not(feature = "macos-android-registration-helper"))]
struct RemovalRequestNames<'a>{own:&'a str,infra:bool,names:[[u8;255];64],lengths:[usize;64],count:usize,
    saw_own:bool,saw_json:bool,saw_socket:bool}
#[cfg(not(feature = "macos-android-registration-helper"))]
impl<'a> RemovalRequestNames<'a>{
    fn new(own:&'a str,infra:bool)->Self{Self{own,infra,names:[[0;255];64],lengths:[0;64],count:0,
        saw_own:false,saw_json:false,saw_socket:false}}
    fn push(&mut self,inode:u64,kind:u8,name:&[u8])->Result<()>{
        if name==b"."||name==b".."{return Ok(());}
        let length=name.len();
        if inode==0||length==0||length>255||self.count>=if self.infra{64}else{2}
            ||name.contains(&b'/')||name.contains(&0)
            ||(0..self.count).any(|i|self.lengths[i]==length&&self.names[i][..length]==*name){return Err(AdmissionFailure::Inventory);}
        if self.infra{
            if kind!=nix::libc::DT_DIR||length!=34||!name.starts_with(b"r-")
                ||native::removal_coordinator::decode_removal_hint(&name[2..]).is_none(){return Err(AdmissionFailure::Inventory);}
            self.saw_own|=name==self.own.as_bytes();
        }else if name==b"request.json"&&kind==nix::libc::DT_REG{self.saw_json=true;}
        else if name==b"s"&&kind==nix::libc::DT_SOCK{self.saw_socket=true;}
        else{return Err(AdmissionFailure::Inventory);}
        self.names[self.count][..length].copy_from_slice(name);self.lengths[self.count]=length;self.count+=1;Ok(())
    }
    fn block(&mut self,bytes:&[u8])->Result<()>{
        if bytes.len()>65536{return Err(AdmissionFailure::Bounds);}let mut at=0;
        while at<bytes.len(){
            if bytes.len()-at<11{return Err(AdmissionFailure::Inventory);}
            let inode=u64::from_ne_bytes(bytes[at..at+8].try_into().map_err(native_error)?);
            let kind=bytes[at+8];let length=usize::from(u16::from_ne_bytes([bytes[at+9],bytes[at+10]]));
            let next=at.checked_add(11+length).filter(|n|*n<=bytes.len()).ok_or(AdmissionFailure::Inventory)?;
            self.push(inode,kind,&bytes[at+11..next])?;at=next;
        }Ok(())
    }
    fn complete(&self)->Result<()>{
        if self.infra&&!self.saw_own||!self.infra&&(!self.saw_json||!self.saw_socket||self.count!=2){return Err(AdmissionFailure::Inventory);}
        Ok(())
    }
}

/// Read-only fixed request originals. This shallow book is subordinate to the
/// one peer worker; it is not an installation walker or a source capability.
#[cfg(not(feature = "macos-android-registration-helper"))]
pub(crate) struct RemovalRequestOriginal {
    book:Option<Book>,id:[u8;16],indices:Option<[usize;6]>,socket:Option<Identity>,
    raw:Vec<u8>,hash:[u8;32],request:Option<crate::macos_remove_protocol::RequestData>,
    entered:bool,ready:Cell<bool>,closed:bool,
}
#[cfg(not(feature = "macos-android-registration-helper"))]
impl RemovalRequestOriginal {
    pub(crate) fn reserved(id:[u8;16])->Option<Self>{
        (id!=[0;16]).then(||Self{book:Some(Book::new()),id,indices:None,socket:None,raw:Vec::new(),hash:[0;32],
            request:None,entered:false,ready:Cell::new(false),closed:false})
    }
    pub(crate) fn working_reservation_bytes()->Option<usize>{
        // Exact finite maxima: six records/names, one1024 Snapshot frame,
        // raw32KiB+parsed<=32KiB, one64KiB read block and one64KiB directory
        // block plus64 fixed255-byte names. These buffers are conservatively
        // charged together even though the same worker uses them in sequence.
        std::mem::size_of::<Self>().checked_add(6*std::mem::size_of::<Record>())?
            .checked_add(6*256)?.checked_add(native::vault_filesystem::SNAPSHOT_FRAME_BYTES)?
            .checked_add(2*crate::macos_remove_protocol::REQUEST_LIMIT)?
            .checked_add(2*65536+std::mem::size_of::<RemovalRequestNames<'_>>())?
            .checked_add(native::android_registration::RemovalClock::project_owned_upper_bound()?)
    }
    fn book(&self)->Result<&Book>{self.book.as_ref().ok_or(AdmissionFailure::Unknown)}
    fn observed<T>(&self,result:Result<T>)->Result<T>{
        if let Err(failure)=result.as_ref(){
            let book=self.book()?;
            if !book.removal_clock_vetoed(){book.note_acl(*failure,Instant::now());}
        }
        result
    }
    fn own_name(&self)->String{format!("r-{}",self.id.iter().map(|b|format!("{b:02x}")).collect::<String>())}
    fn fixed_names(book:&Book,index:usize,own:&str,infra:bool,end:Instant,stop:&watch::Receiver<bool>)->Result<()> {
        let mut block=[0u8;65536];let mut names=RemovalRequestNames::new(own,infra);
        loop{
            book.point(end,stop)?;
            let used=native::directory_block(book.fd(index)?.as_fd(),&mut block).map_err(native_error)?;
            book.point(end,stop)?;
            if used>block.len(){return Err(AdmissionFailure::Bounds);}
            if used==0{break;}names.block(&block[..used])?;
        }
        names.complete()?;book.check_name(index,end,stop)
    }
    fn socket_data(stat:&FileStat)->Result<Identity>{
        if stat.st_mode!=(SFlag::S_IFSOCK.bits()|0o666)||stat.st_uid!=0||stat.st_gid!=0||stat.st_flags!=0||stat.st_nlink!=1{
            return Err(AdmissionFailure::Ownership);
        }
        Ok(Identity::of(stat))
    }
    pub(crate) fn read_once(&mut self,end:Instant,stop:&watch::Receiver<bool>)->Result<()> {
        if self.entered||self.closed{return Err(AdmissionFailure::AlreadyUsed);}
        self.entered=true;
        let result=(||{
            let name=self.own_name();let book=self.book.as_mut().ok_or(AdmissionFailure::Unknown)?;
            book.records.try_reserve_exact(6).map_err(|_|AdmissionFailure::Bounds)?;
            if book.records.capacity()!=6{return Err(AdmissionFailure::Bounds);}
            book.arm_acl_once(end,stop)?;book.started=true;
            let root=book.open(None,"/",true,end,stop)?;
            let library=book.open(Some(root),"Library",true,end,stop)?;
            let support=book.open(Some(library),"Application Support",true,end,stop)?;
            let infra=book.open(Some(support),"MobileReleaseKit-RemovalRequests",true,end,stop)?;
            book.fixed_code_mode(infra,0o755,end,stop)?;
            Self::fixed_names(book,infra,&name,true,end,stop)?;
            let directory=book.open(Some(infra),&name,true,end,stop)?;
            book.fixed_code_mode(directory,0o755,end,stop)?;
            Self::fixed_names(book,directory,&name,false,end,stop)?;
            book.point(end,stop)?;
            let socket=stat::fstatat(book.fd(directory)?,"s",AtFlags::AT_SYMLINK_NOFOLLOW).map_err(native_error)?;
            self.socket=Some(Self::socket_data(&socket)?);book.point(end,stop)?;
            let json=book.open(Some(directory),"request.json",false,end,stop)?;
            book.fixed_code_mode(json,0o444,end,stop)?;
            self.indices=Some([root,library,support,infra,directory,json]);
            let size=book.records[json].identity.and_then(|id|u64::try_from(id.size).ok())
                .filter(|size|*size>0&&*size<=crate::macos_remove_protocol::REQUEST_LIMIT as u64).ok_or(AdmissionFailure::Bounds)?;
            let (_,raw)=book.read(json,size,true,end,stop)?;
            self.raw=raw; // same actual bytes are retained before parsing/POST
            if self.raw.capacity()>crate::macos_remove_protocol::REQUEST_LIMIT{return Err(AdmissionFailure::Bounds);}
            self.hash=Sha256::digest(&self.raw).into();
            let parsed=crate::macos_remove_protocol::RequestData::parse_data(&self.raw).map_err(|_|AdmissionFailure::Inventory)?;
            if native::removal_coordinator::decode_removal_hint(parsed.binding_data().fields_data().request_id.as_bytes())!=Some(self.id)
                ||parsed.owned_bytes_data().is_none_or(|n|n>crate::macos_remove_protocol::REQUEST_LIMIT){return Err(AdmissionFailure::Bounds);}
            self.request=Some(parsed);book.point(end,stop)?;Ok(())
        })();
        self.observed(result)
    }
    /// Immediately after parsing: attach the one restrictive older Parent
    /// clock. It is not yet authenticated and cannot create a peer/consent.
    pub(crate) fn bind_clock_once(&mut self,gate:AppRemovalWorkGate,end:Instant,stop:&watch::Receiver<bool>)->Result<()> {
        if !self.entered||self.closed||self.ready.get()||self.request.is_none(){return Err(AdmissionFailure::AlreadyUsed);}
        let book=self.book.as_mut().ok_or(AdmissionFailure::Unknown)?;
        if book.removal_gate.is_some(){return Err(AdmissionFailure::AlreadyUsed);}
        book.removal_gate=Some(gate);let result=book.point(end,stop);
        self.observed(result)?;self.ready.set(true);self.recheck(end,stop)
    }
    pub(crate) fn request(&self)->Result<&crate::macos_remove_protocol::RequestData>{self.request.as_ref().ok_or(AdmissionFailure::Inventory)}
    pub(crate) fn raw(&self)->&[u8]{&self.raw}
    pub(crate) fn hash(&self)->[u8;32]{self.hash}
    pub(crate) fn first_failure(&self)->Option<(AdmissionFailure,Instant)>{self.book.as_ref().and_then(Book::first_failure)}
    pub(crate) fn parent_vetoed(&self)->bool{self.book.as_ref().is_some_and(Book::removal_clock_vetoed)}
    pub(crate) fn originals(&self)->Result<[std::os::fd::BorrowedFd<'_>;3]>{
        if !self.ready.get(){return Err(AdmissionFailure::Unknown);}
        let indices=self.indices.ok_or(AdmissionFailure::Unknown)?;let book=self.book()?;
        Ok([book.fd(indices[3])?.as_fd(),book.fd(indices[4])?.as_fd(),book.fd(indices[5])?.as_fd()])
    }
    pub(crate) fn recheck(&self,end:Instant,stop:&watch::Receiver<bool>)->Result<()> {
        let result=(||{
            if !self.ready.get()||self.closed{return Err(AdmissionFailure::AlreadyUsed);}
            let book=self.book()?;book.point(end,stop)?;
            for index in self.indices.ok_or(AdmissionFailure::Unknown)?{book.check_name(index,end,stop)?;}
            let directory=self.indices.ok_or(AdmissionFailure::Unknown)?[4];
            let socket=stat::fstatat(book.fd(directory)?,"s",AtFlags::AT_SYMLINK_NOFOLLOW).map_err(native_error)?;
            if Some(Self::socket_data(&socket)?)!=self.socket{return Err(AdmissionFailure::Identity);}
            book.point(end,stop)
        })();
        if result.is_err(){self.ready.set(false);}self.observed(result)
    }
    pub(crate) fn settle(&mut self,expired:&mut dyn FnMut(Option<(AdmissionFailure,Instant)>)->bool)->bool {
        self.ready.set(false);if self.closed{return false;}
        let Some(book)=self.book.as_mut()else{return false;};
        if !self.entered&&book.never_started(){self.book.take();self.closed=true;return true;}
        let outcome=book.settle(expired);let first=book.first_failure();
        let verdict=book.cleanup_verdict(first);let own=expired(first);
        if outcome!=CloseOutcome::Settled||!book.settled()||own||verdict!=AppRemovalCleanup::Allowed{return false;}
        self.book.take();self.closed=true;true
    }
    pub(crate) fn settled(&self)->bool{self.closed&&self.book.is_none()}
    pub(crate) fn retained_bytes(&self)->Option<usize>{
        std::mem::size_of::<Self>().checked_add(self.raw.capacity())?.checked_add(match &self.request{
            Some(value)=>value.owned_bytes_data()?,None=>0})?.checked_add(match &self.book{
            Some(book)=>book.retained_heap_bytes()?,None=>0})
    }
}
#[cfg(not(feature = "macos-android-registration-helper"))]
impl Drop for RemovalRequestOriginal {fn drop(&mut self){
    if let Some(book)=self.book.take(){
        if book.settled(){drop(book)}else{std::mem::forget(book)}
    }
}}

fn fetch_helper_name(selection:&VerifiedRuntime)->&'static str {
    #[cfg(all(test, debug_assertions, feature="desktop-shell", feature="custom-protocol", feature="macos-installed-observation", not(feature="development-runtime"), not(feature="ubuntu-runtime-publisher"), not(feature="macos-installed-installer"), target_os="macos", target_pointer_width="64", any(target_arch="aarch64", target_arch="x86_64")))]
    if let Some(name)=crate::runtime::fetch_observation::helper_name(selection){return name}
    "git_remote_helper_bootstrap.py"
}
fn fetch_worker_name(selection:&VerifiedRuntime)->&'static str {
    #[cfg(all(test, debug_assertions, feature="desktop-shell", feature="custom-protocol", feature="macos-installed-observation", not(feature="development-runtime"), not(feature="ubuntu-runtime-publisher"), not(feature="macos-installed-installer"), target_os="macos", target_pointer_width="64", any(target_arch="aarch64", target_arch="x86_64")))]
    if let Some(name)=crate::runtime::fetch_observation::helper_name(selection){return name}
    "git_remote_bootstrap.py"
}
fn push_helper_name(selection:&VerifiedRuntime)->&'static str {
    #[cfg(all(test, debug_assertions, feature="desktop-shell", feature="custom-protocol", feature="macos-installed-observation", not(feature="development-runtime"), not(feature="ubuntu-runtime-publisher"), not(feature="macos-installed-installer"), target_os="macos", target_pointer_width="64", any(target_arch="aarch64", target_arch="x86_64")))]
    if let Some(name)=crate::runtime::push_observation::helper_name(selection){return name}
    "git_push_helper_bootstrap.py"
}
fn push_worker_name(selection:&VerifiedRuntime)->&'static str {
    #[cfg(all(test, debug_assertions, feature="desktop-shell", feature="custom-protocol", feature="macos-installed-observation", not(feature="development-runtime"), not(feature="ubuntu-runtime-publisher"), not(feature="macos-installed-installer"), target_os="macos", target_pointer_width="64", any(target_arch="aarch64", target_arch="x86_64")))]
    if let Some(name)=crate::runtime::push_observation::helper_name(selection){return name}
    "git_push_bootstrap.py"
}
struct Record { state: State, fd: Option<OwnedFd>, parent: Option<usize>, name: String, identity: Option<Identity>, android_flags: Option<u32> }
struct Book { inspection_phase: inspection_phase::Phase, upload_key_inspection:bool, initialization_agent_inspection:bool,workflow_edit_agent_inspection:bool, records: Vec<Record>, started: bool, inspected: bool, prepared: bool, unknown: bool, closed: bool,
    // Three fixed current roots and one authenticated retained root at a time.
    // Capturing opaque metadata never substitutes for record/signature admission.
    bundle_metadata: [Option<(Identity,crate::macos_existing_app_metadata::SnapshotData)>;3],
    retained_bundle_metadata: Option<(usize, Identity, crate::macos_existing_app_metadata::SnapshotData)>,
    tool_ca_required: bool, tool_ca: Option<(usize,u64,String)>,
    fetch_helper_required:bool,fetch_helper:Option<usize>,
    push_helper_required:bool,push_helper:Option<usize>,
    history_nomination: Option<HistoryProviderNomination>, history_provider: Option<usize>,
    store: Option<store_runtime::Originals>,
    #[cfg(not(feature = "macos-android-registration-helper"))]
    registration_gate: Option<crate::saved_command_owner::AndroidRegistrationWorkGate>,
    #[cfg(not(feature = "macos-android-registration-helper"))]
    removal_gate: Option<AppRemovalWorkGate>,
    #[cfg(not(feature = "macos-android-registration-helper"))]
    removal_clock_veto: Cell<bool>,
    #[cfg(not(feature = "macos-android-registration-helper"))]
    removal_acl_derived: Cell<Option<(SnapshotFailure,Instant)>>,
    android_acl: Option<std::sync::Mutex<android_runtime::Audit>>,
    // Constructors are DATA only. Entered survives a lost frame allocation.
    acl_entered: bool, acl: Option<RefCell<SnapshotBook>>,
    acl_invalid: Cell<bool>, acl_first: Cell<Option<(AdmissionFailure, Instant)>> }
fn map_acl_failure(failure: SnapshotFailure) -> AdmissionFailure { match failure {
    SnapshotFailure::Refused => AdmissionFailure::Ownership, SnapshotFailure::Native => AdmissionFailure::Native,
    SnapshotFailure::Bounds => AdmissionFailure::Bounds, SnapshotFailure::Stopped => AdmissionFailure::Stopped,
    SnapshotFailure::Unknown => AdmissionFailure::Unknown,
} }
fn earliest_failure(a: Option<(AdmissionFailure, Instant)>, b: Option<(AdmissionFailure, Instant)>)
    -> Option<(AdmissionFailure, Instant)> {
    match (a, b) { (Some(a), Some(b)) => Some(if a.1 <= b.1 { a } else { b }), (a, b) => a.or(b) }
}
fn selection_heap_bytes(selected: &VerifiedRuntime) -> Option<usize> {
    selected.python.capacity().checked_add(selected.bootstrap.capacity())?
        .checked_add(selected.core.capacity())?.checked_add(selected.cwd.capacity())
}
// An interrupted read transferred no bytes. Preserve the original descriptor,
// offset and deadline; other errors still end the inspection immediately.
fn read_runtime_block(mut point: impl FnMut() -> Result<()>, mut read: impl FnMut() -> nix::Result<usize>) -> Result<usize> {
    loop {
        point()?;
        match read() {
            Err(nix::errno::Errno::EINTR) => continue,
            result => return result.map_err(native_error),
        }
    }
}

#[cfg(test)]
#[test]
fn interrupted_runtime_read_obeys_the_original_inspection_cutoff() {
    use nix::errno::Errno;
    let mut replies = [Err(Errno::EINTR), Ok(7)].into_iter();
    assert_eq!(read_runtime_block(|| Ok(()), || replies.next().unwrap()), Ok(7));
    for failure in [AdmissionFailure::Stopped, AdmissionFailure::Deadline] {
        let mut cuts = [Ok(()), Err(failure)].into_iter();
        let mut reads = 0;
        assert_eq!(read_runtime_block(|| cuts.next().unwrap(), || { reads += 1; Err(Errno::EINTR) }), Err(failure));
        assert_eq!(reads, 1);
    }
    let mut replies = [Err(Errno::EIO)].into_iter();
    assert_eq!(read_runtime_block(|| Ok(()), || replies.next().unwrap()), Err(AdmissionFailure::Native));
}

fn native_error<T>(_: T) -> AdmissionFailure { AdmissionFailure::Native }
fn checkpoint(end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
    if *stop.borrow() || stop.has_changed().is_err() { return Err(AdmissionFailure::Stopped); }
    if Instant::now() >= end { return Err(AdmissionFailure::Deadline); } Ok(())
}
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
fn digest(bytes: &[u8]) -> String { hex_encode(&Sha256::digest(bytes)) }
fn sha(value: &str) -> bool { value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) }
fn metadata(s: &FileStat, directory: bool) -> Result<Identity> {
    let kind = if directory { SFlag::S_IFDIR } else { SFlag::S_IFREG };
    if s.st_mode & SFlag::S_IFMT.bits() != kind.bits() || s.st_uid != 0 || s.st_mode & 0o7022 != 0
        || (!directory && s.st_nlink != 1) { return Err(AdmissionFailure::Ownership); }
    Ok(Identity::of(s))
}
impl Book {
    fn new() -> Self { Self { inspection_phase: inspection_phase::Phase::default(), upload_key_inspection:false, initialization_agent_inspection:false,workflow_edit_agent_inspection:false, records: Vec::new(), started: false, inspected: false, prepared: false, unknown: false, closed: false,
        history_nomination: None, history_provider: None, tool_ca_required:false, tool_ca:None,fetch_helper_required:false,fetch_helper:None,push_helper_required:false,push_helper:None,
        store: None, bundle_metadata: [None;3], retained_bundle_metadata: None,
        #[cfg(not(feature = "macos-android-registration-helper"))]
        registration_gate: None,
        #[cfg(not(feature = "macos-android-registration-helper"))]
        removal_gate: None,
        #[cfg(not(feature = "macos-android-registration-helper"))]
        removal_clock_veto: Cell::new(false),
        #[cfg(not(feature = "macos-android-registration-helper"))]
        removal_acl_derived: Cell::new(None),
        android_acl: None, acl_entered: false, acl: None, acl_invalid: Cell::new(false), acl_first: Cell::new(None) } }
    #[cfg(not(feature = "macos-android-registration-helper"))]
    fn removal_point_result(&self,result:std::result::Result<(),AppRemovalCut>)->Result<()>{
        match result{Ok(())=>Ok(()),Err(AppRemovalCut::Local(failure))=>Err(failure),
            Err(AppRemovalCut::ParentClock)=>{self.removal_clock_veto.set(true);Err(AdmissionFailure::Unknown)}}
    }
    #[cfg(not(feature = "macos-android-registration-helper"))]
    fn removal_clock_vetoed(&self)->bool{self.removal_clock_veto.get()}
    #[cfg(not(feature = "macos-android-registration-helper"))]
    fn registration_point_result(&self,result:std::result::Result<(),crate::saved_command_owner::AndroidRegistrationSourceWorkFailure>)->Result<()>{
        use crate::saved_command_owner::AndroidRegistrationSourceWorkFailure as F;
        self.removal_point_result(result.map_err(|failure|match failure{
            F::Local(failure)=>AppRemovalCut::Local(failure),F::ParentClock=>AppRemovalCut::ParentClock,
        }))
    }
    #[cfg(not(feature = "macos-android-registration-helper"))]
    fn merge_cleanup_data(registration:AppRemovalCleanup,removal:AppRemovalCleanup)->AppRemovalCleanup{
        use AppRemovalCleanup as V;
        if registration==V::LocalExpired || removal==V::LocalExpired{V::LocalExpired}
        else if registration==V::ParentClock || removal==V::ParentClock{V::ParentClock}else{V::Allowed}
    }
    /// This exact callback/final-cut verdict is sampled once. Its marker is
    /// never inferred from an older point or the operation's global Unknown.
    #[cfg(not(feature = "macos-android-registration-helper"))]
    fn cleanup_verdict(&self,first:Option<(AdmissionFailure,Instant)>)->AppRemovalCleanup{
        self.removal_clock_veto.set(false);
        let registration=self.registration_gate.as_ref().map_or(AppRemovalCleanup::Allowed,
            |gate|gate.source_cleanup_verdict(first));
        let removal=self.removal_gate.as_ref().map_or(AppRemovalCleanup::Allowed,
            |gate|gate.source_cleanup_verdict(first));
        let verdict=Self::merge_cleanup_data(registration,removal);
        self.removal_clock_veto.set(verdict==AppRemovalCleanup::ParentClock);verdict
    }
    fn source_acl_first(&self,first:Option<(SnapshotFailure,Instant)>)->Option<(AdmissionFailure,Instant)>{
        #[cfg(not(feature = "macos-android-registration-helper"))]
        if first.is_some() && first==self.removal_acl_derived.get(){return None;}
        first.map(|(failure,at)|(map_acl_failure(failure),at))
    }
    #[cfg(not(feature = "macos-android-registration-helper"))]
    fn remember_acl_parent_veto(&self,first:Option<(SnapshotFailure,Instant)>)->bool{
        // The bool callback returned true ONLY for a typed Parent veto while
        // the actual native first was None. SnapshotBook synchronously records
        // Stopped before any further native operation. Exclude only THAT tuple.
        let Some(value@(SnapshotFailure::Stopped,_))=first else{self.invalid_acl();return false;};
        if self.removal_acl_derived.get().is_some_and(|old|old!=value){self.invalid_acl();return false;}
        self.removal_acl_derived.set(Some(value));self.removal_clock_veto.set(true);true
    }
    fn point(&self,end:Instant,stop:&watch::Receiver<bool>)->Result<()> {
        #[cfg(not(feature = "macos-android-registration-helper"))]
        self.removal_clock_veto.set(false);
        #[cfg(not(feature = "macos-android-registration-helper"))]
        if let Some(gate)=&self.registration_gate{self.registration_point_result(gate.source_work_classified())?;}
        #[cfg(not(feature = "macos-android-registration-helper"))]
        if let Some(gate)=&self.removal_gate{self.removal_point_result(gate.cut())?;}
        checkpoint(end,stop)
    }
    fn note_acl(&self, failure: AdmissionFailure, at: Instant) {
        self.acl_first.set(earliest_failure(self.acl_first.get(), Some((failure, at))));
        #[cfg(not(feature = "macos-android-registration-helper"))]
        if let Some(gate)=&self.registration_gate{gate.source_note(failure,at);}
        #[cfg(not(feature = "macos-android-registration-helper"))]
        if let Some(gate)=&self.removal_gate{gate.source_note(failure,at);}
    }
    fn invalid_acl(&self) -> AdmissionFailure {
        self.acl_invalid.set(true); self.note_acl(AdmissionFailure::Unknown, Instant::now()); AdmissionFailure::Unknown
    }
    fn first_failure(&self) -> Option<(AdmissionFailure, Instant)> {
        let native = match (self.acl_entered, &self.acl) {
            (false, None) => None,
            (true, Some(acl)) if self.android_acl.is_none() => match acl.try_borrow() {
                Ok(acl) => self.source_acl_first(acl.first_failure()),
                Err(_) => { self.invalid_acl(); None },
            },
            _ => { self.invalid_acl(); None },
        };
        let first=earliest_failure(self.acl_first.get(), native);
        #[cfg(not(feature = "macos-android-registration-helper"))]
        let first=earliest_failure(first,self.registration_gate.as_ref().and_then(|gate|gate.source_first()));
        #[cfg(not(feature = "macos-android-registration-helper"))]
        let first=earliest_failure(first,self.removal_gate.as_ref().and_then(|gate|gate.source_first()));
        first
    }
    fn pristine(&self) -> bool { !self.started && !self.inspected && !self.prepared && !self.closed && !self.unknown
        && self.records.is_empty() && !self.acl_invalid.get() && self.acl_first.get().is_none() }
    fn never_started(&self) -> bool {
        self.pristine() && !self.acl_entered && self.acl.is_none() && self.android_acl.is_none()
    }
    fn inspection_ready(&self) -> bool {
        self.pristine() && if self.android_acl.is_some() {
            !self.acl_entered && self.acl.is_none() // Android's own arm/inspection is the only authority.
        } else {
            self.acl_entered && self.acl.as_ref().is_some_and(|acl| acl.try_borrow().is_ok_and(|acl|
                acl.not_started() && acl.quiescent() && acl.retained_frame_bytes() > 0))
        }
    }
    fn admission_custody_ready(&self) -> bool {
        if self.closed || self.unknown || self.acl_invalid.get() || self.acl_first.get().is_some() { return false; }
        match (self.android_acl.is_some(), self.acl_entered, &self.acl) {
            (true, false, None) => true, // Android retains its own sealed admission checks.
            (false, true, Some(cell)) => match cell.try_borrow() {
                Ok(acl) => acl.first_failure().is_none() && acl.quiescent() && !acl.settled()
                    && acl.retained_frame_bytes() > 0,
                Err(_) => { self.invalid_acl(); false },
            },
            _ => false,
        }
    }
    fn arm_acl_once(&mut self, end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        if !self.never_started() { return Err(AdmissionFailure::AlreadyUsed); }
        self.point(end, stop)?;
        // Only the already-registered original inspector may enter here, AFTER
        // its original entry barrier. No coordinator/Registry native allocation.
        self.acl_entered = true;
        self.acl = Some(RefCell::new(SnapshotBook::new()));
        let acl = self.acl.as_ref().ok_or_else(|| self.invalid_acl())?.try_borrow().map_err(|_| self.invalid_acl())?;
        // new() returns an empty frame on allocation failure; retain that real
        // result before noting Bounds at its original return.
        let result = if acl.retained_frame_bytes() == 0 { Err(AdmissionFailure::Bounds) }
            else if !acl.not_started() || !acl.quiescent() { Err(AdmissionFailure::Unknown) } else { Ok(()) };
        drop(acl);
        if let Err(failure) = result { self.note_acl(failure, Instant::now()); return Err(failure); }
        self.point(end, stop)
    }
    fn common_settled(&self) -> bool {
        if self.acl_invalid.get() { return false; }
        match (self.android_acl.is_some(), self.acl_entered, &self.acl) {
            (true, false, None) => true, // Android finality is checked separately below.
            (false, false, None) => !self.started && self.records.is_empty(),
            (false, true, Some(acl)) => match acl.try_borrow() {
                Ok(acl) => acl.settled() && acl.quiescent(), Err(_) => { self.invalid_acl(); false },
            },
            _ => false,
        }
    }
    // Heap-only owned charge. The containing slot counts Book's inline layout
    // exactly once; frame bytes cannot bound live filesec/ACL/qualifier storage.
    fn retained_heap_bytes(&self) -> Option<usize> {
        if self.unknown || self.acl_invalid.get() || self.android_acl.is_some() { return None; }
        let frame = match (self.acl_entered, &self.acl) {
            (false, None) if !self.started && self.records.is_empty() => 0,
            (true, Some(acl)) => {
                let acl = acl.try_borrow().map_err(|_| self.invalid_acl()).ok()?;
                if !acl.quiescent() || (acl.retained_frame_bytes() == 0 && !acl.settled()) { return None; }
                acl.retained_frame_bytes()
            },
            _ => return None,
        };
        let mut bytes = self.records.capacity().checked_mul(std::mem::size_of::<Record>())?.checked_add(frame)?;
        for record in &self.records { bytes = bytes.checked_add(record.name.capacity())?; }
        if let Some(nomination)=&self.history_nomination{bytes=bytes.checked_add(nomination.retained_bytes()?)?;}
        if let Some((_,_,sha))=&self.tool_ca{bytes=bytes.checked_add(sha.capacity())?;}
        #[cfg(not(feature = "macos-android-registration-helper"))]
        if let Some(gate)=&self.removal_gate{bytes=bytes.checked_add(gate.retained_bytes()?)?;}
        Some(bytes)
    }
    fn retained_original_count(&self)->Option<usize>{
        if !self.admission_custody_ready() {return None;}
        if self.records.iter().any(|record|match record.state {
            State::Owned=>record.fd.is_none(),State::NoHandle|State::Closed=>record.fd.is_some(),_=>true,
        }) {return None;}
        Some(self.records.iter().filter(|record|record.fd.is_some()).count())
    }
    fn fd(&self, index: usize) -> Result<&OwnedFd> { self.records.get(index).and_then(|r| r.fd.as_ref()).ok_or(AdmissionFailure::Unknown) }
    fn reserve(&mut self, parent: Option<usize>, name: &str) -> Result<usize> {
        if self.records.len() >= crate::macos_install_record::RUNTIME_RECORD_LIMIT || !budget::admits_next(self.records.iter().filter(|r| r.fd.is_some()).count()) { return Err(AdmissionFailure::Bounds); }
        let i = self.records.len(); self.records.push(Record { state: State::Reserved, fd: None, parent, name: name.into(), identity: None, android_flags: None }); Ok(i)
    }
    fn filesystem(&self, index: usize, identity: Identity, stopped: &mut dyn FnMut() -> bool) -> Result<()> {
        if stopped(){return Err(AdmissionFailure::Stopped);}
        let fd = self.fd(index)?;
        let fs = statfs::fstatfs(fd).map_err(native_error)?;
        if stopped(){return Err(AdmissionFailure::Stopped);}
        if fs.filesystem_type_name() != "apfs" || !fs.flags().contains(MntFlags::MNT_LOCAL)
            || fs.flags().intersects(MntFlags::MNT_UNION | MntFlags::MNT_AUTOMOUNTED | MntFlags::MNT_IGNORE_OWNERSHIP) {
            return Err(AdmissionFailure::Ownership);
        }
        if let Some(audit)=&self.android_acl {
            if self.acl_entered || self.acl.is_some() { return Err(self.invalid_acl()); }
            let record=&self.records[index];
            return audit.lock().map_err(|_|AdmissionFailure::Unknown)?.observe(fd.as_fd(),
                identity,record.android_flags.ok_or(AdmissionFailure::Identity)?);
        }
        if !self.acl_entered || self.acl_invalid.get() { return Err(self.invalid_acl()); }
        let expected = identity.acl_expected()?;
        let cell = self.acl.as_ref().ok_or_else(|| self.invalid_acl())?;
        let mut acl = cell.try_borrow_mut().map_err(|_| self.invalid_acl())?;
        #[cfg(not(feature = "macos-android-registration-helper"))]
        let parent_veto=Cell::new(false);
        let result = acl.observe_phased(fd.as_fd(), expected, Policy::Empty,&mut |phase,first|{
            #[cfg(not(feature = "macos-android-registration-helper"))]
            if let Some(gate)=&self.registration_gate {
                let local=self.source_acl_first(first);
                if let Some((failure,at))=local{gate.source_note(failure,at);}
                let parent=if phase==native::vault_filesystem::ObservePhase::Cleanup {
                    // SnapshotBook's actual close tail remains non-WAITing.
                    match gate.source_cleanup_verdict(local){AppRemovalCleanup::Allowed=>false,
                        AppRemovalCleanup::LocalExpired=>return true,AppRemovalCleanup::ParentClock=>true}
                }else{match gate.source_work_classified(){Ok(())=>false,
                    Err(crate::saved_command_owner::AndroidRegistrationSourceWorkFailure::Local(_))=>return true,
                    Err(crate::saved_command_owner::AndroidRegistrationSourceWorkFailure::ParentClock)=>true}};
                if parent{if first.is_none(){parent_veto.set(true);}return true;}
            }
            #[cfg(not(feature = "macos-android-registration-helper"))]
            if let Some(gate)=&self.removal_gate {
                let local=self.source_acl_first(first);
                if let Some((failure,at))=local{gate.source_note(failure,at);}
                let parent=if phase==native::vault_filesystem::ObservePhase::Cleanup{
                    match gate.cleanup_cut(local){AppRemovalCleanup::Allowed=>false,
                        AppRemovalCleanup::LocalExpired=>return true,AppRemovalCleanup::ParentClock=>true}
                }else{match gate.cut(){Ok(())=>false,Err(AppRemovalCut::Local(_))=>return true,Err(AppRemovalCut::ParentClock)=>true}};
                if parent{if first.is_none(){parent_veto.set(true);}return true;}
            }
            let _=(phase,first);stopped()
        }).map_err(map_acl_failure);
        #[cfg(not(feature = "macos-android-registration-helper"))]
        if parent_veto.get(){
            if !matches!(result,Err(AdmissionFailure::Stopped)) || !self.remember_acl_parent_veto(acl.first_failure()){
                return Err(self.invalid_acl());
            }
            return Err(AdmissionFailure::Unknown);
        }
        if let Some((failure,at))=self.source_acl_first(acl.first_failure()){self.note_acl(failure,at);}
        result
    }

    fn open(&mut self, parent: Option<usize>, name: &str, directory: bool, end: Instant, stop: &watch::Receiver<bool>) -> Result<usize> {
        self.point(end, stop)?;
        let index = self.reserve(parent, name)?;
        let before = if let Some(parent) = parent {
            stat::fstatat(self.fd(parent)?, name, AtFlags::AT_SYMLINK_NOFOLLOW)
        } else { stat::lstat(Path::new("/")) }.map_err(native_error)?;
        self.point(end, stop)?;
        let identity = metadata(&before, directory)?;
        if self.android_acl.is_some() {
            self.records[index].identity=Some(identity);self.records[index].android_flags=Some(before.st_flags);
        }
        self.records[index].state = State::Acquiring;
        let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC
            | if directory { OFlag::O_DIRECTORY } else { OFlag::empty() };
        let opened = if let Some(parent) = parent { fcntl::openat(self.fd(parent)?, name, flags, Mode::empty()) }
            else { fcntl::open(Path::new("/"), flags, Mode::empty()) };
        match opened {
            Ok(fd) => { self.records[index].fd = Some(fd); self.records[index].state = State::Owned; }
            Err(_) => { self.records[index].state = State::NoHandle; return Err(AdmissionFailure::Native); }
        }
        self.point(end, stop)?;
        let after = stat::fstat(self.fd(index)?).map_err(native_error)?;
        if metadata(&after, directory)? != identity { return Err(AdmissionFailure::Identity); }
        self.records[index].identity = Some(identity);
        self.filesystem(index, identity, &mut || self.point(end, stop).is_err())?;
        self.check_name(index, end, stop)?; Ok(index)
    }
    fn check_name(&self, index: usize, end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        self.check_name_with(index,&mut ||self.point(end,stop))
    }
    fn check_identity_with(&self, index: usize, point: &mut dyn FnMut()->Result<()>) -> Result<()> {
        point()?;
        let record = &self.records[index]; let identity = record.identity.ok_or(AdmissionFailure::Identity)?;
        let actual = stat::fstat(self.fd(index)?).map_err(native_error)?;
        point()?;
        let named = if let Some(parent) = record.parent {
            stat::fstatat(self.fd(parent)?, record.name.as_str(), AtFlags::AT_SYMLINK_NOFOLLOW)
        } else { stat::lstat(Path::new("/")) }.map_err(native_error)?;
        point()?;
        if Identity::of(&actual) != identity || Identity::of(&named) != identity
            || record.android_flags.is_some_and(|flags|actual.st_flags!=flags || named.st_flags!=flags) { return Err(AdmissionFailure::Identity); }
        Ok(())
    }
    fn check_name_with(&self, index: usize, point: &mut dyn FnMut()->Result<()>) -> Result<()> {
        self.check_identity_with(index,point)?;
        self.bundle_metadata_post_with(index,point)?;
        let identity=self.records[index].identity.ok_or(AdmissionFailure::Identity)?;
        self.filesystem(index, identity, &mut || point().is_err())?; point()
    }
    fn installed_bundle_slot(&self,index:usize)->Option<usize> {
        use crate::macos_install_paths as paths;
        // Complete held ancestry, not an extension or inventory-controlled path.
        // Retained generations, input roots, runtime bundles and ordinary children
        // cannot enroll an attribute through this canonical-current policy.
        let roots:[&[&str];3]=[
            &["/","Library","Application Support","MobileReleaseKit",paths::APP_NAME],
            &["/","Library","Application Support","MobileReleaseKit",paths::APP_NAME,"Contents","Helpers",paths::PAYLOAD_NAME],
            &["/","Library","Application Support","MobileReleaseKit",paths::APP_NAME,"Contents","Helpers","MobileReleaseKitLauncher.app"],
        ];
        roots.iter().position(|names| {
            let mut current=Some(index);
            for name in names.iter().rev() {
                let Some(record)=current.and_then(|i|self.records.get(i)) else{return false;};
                if record.name!=*name{return false;}
                current=record.parent;
            }
            current.is_none()
        })
    }
    fn read_bundle_metadata_with(&self,index:usize,point:&mut dyn FnMut()->Result<()>)
        ->Result<crate::macos_existing_app_metadata::SnapshotData> {
        use crate::macos_existing_app_metadata::{MACL_BYTES_LIMIT,SnapshotData};
        point()?;
        let mut bytes=zeroize::Zeroizing::new([0u8;MACL_BYTES_LIMIT]);
        let used=native::existing_app_macl(self.fd(index)?.as_fd(),&mut bytes).map_err(native_error)?;
        point()?;
        SnapshotData::from_observed_bytes_data(&bytes[..used]).ok_or(AdmissionFailure::Bounds)
    }
    fn bundle_metadata_post_with(&self,index:usize,point:&mut dyn FnMut()->Result<()>)->Result<()> {
        let snapshot = self.installed_bundle_slot(index).and_then(|slot| self.bundle_metadata[slot])
            .or_else(|| self.retained_bundle_metadata.filter(|(original, _, _)| *original == index)
                .map(|(_, identity, first)| (identity, first)));
        if let Some((identity, first)) = snapshot {
            if self.records[index].identity != Some(identity)
                || self.read_bundle_metadata_with(index,point)? != first {
                return Err(AdmissionFailure::Identity);
            }
            self.check_identity_with(index,point)?;
        }
        Ok(())
    }
    fn capture_bundle_metadata(&self, index: usize, end: Instant, stop: &watch::Receiver<bool>)
        -> Result<(Identity, crate::macos_existing_app_metadata::SnapshotData)> {
        self.check_name(index,end,stop)?;
        let identity = self.records[index].identity.ok_or(AdmissionFailure::Identity)?;
        if identity.mode != 0o040555 || identity.uid != 0 || identity.gid != 0 || identity.flags != 0 {
            return Err(AdmissionFailure::Ownership);
        }
        Ok((identity, self.read_bundle_metadata_with(index,&mut || self.point(end,stop))?))
    }
    // Installation history calls this after matching the recorded generation
    // to this held original. A retained-looking path alone grants no exception.
    fn capture_validated_retained_bundle(&mut self, index: usize, end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        if self.retained_bundle_metadata.is_some() || self.installed_bundle_slot(index).is_some() {
            return Err(AdmissionFailure::AlreadyUsed);
        }
        let (identity, captured) = self.capture_bundle_metadata(index,end,stop)?;
        self.retained_bundle_metadata = Some((index, identity, captured));
        self.check_name(index,end,stop)
    }
    fn installed_attributes(&mut self,index:usize,end:Instant,stop:&watch::Receiver<bool>)->Result<()> {
        let Some(slot)=self.installed_bundle_slot(index) else {
            return native::no_xattrs(self.fd(index)?.as_fd()).map_err(native_error);
        };
        let (identity, captured) = self.capture_bundle_metadata(index,end,stop)?;
        if let Some((original,first))=self.bundle_metadata[slot] {
            if original!=identity || first!=captured{return Err(AdmissionFailure::Identity);}
        }
        self.bundle_metadata[slot]=Some((identity,captured));
        self.check_name(index,end,stop)
    }
    fn initial_entry_attributes(&mut self, index: usize, end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        use crate::macos_existing_app_metadata::{MACL_BYTES_LIMIT, SnapshotData};
        if self.installed_bundle_slot(index) != Some(0) || self.bundle_metadata[0].is_some() {
            return Err(AdmissionFailure::AlreadyUsed);
        }
        self.check_name(index,end,stop)?;
        let initial = self.records[index].identity.ok_or(AdmissionFailure::Identity)?;
        if initial.mode != 0o040555 || initial.uid != 0 || initial.gid != 0 || initial.flags != 0 {
            return Err(AdmissionFailure::Ownership);
        }
        let mut bytes = zeroize::Zeroizing::new([0u8; MACL_BYTES_LIMIT]);
        self.point(end,stop)?;
        let (initial_size, changed) = native::initial_app_macl(self.fd(index)?.as_fd(), &mut bytes).map_err(native_error)?;
        self.point(end,stop)?;
        let first = SnapshotData::from_observed_bytes_data(&bytes[..initial_size]).ok_or(AdmissionFailure::Bounds)?;
        let (identity, captured) = if changed {
            // One stable reread on the same FD, inside the original deadline.
            // Only the ctime of this still-unpublished root may advance.
            let fd = self.fd(index)?;
            let after = Identity::of(&stat::fstat(fd).map_err(native_error)?);
            if !initial.opening_ctime_advance(after) { return Err(AdmissionFailure::Identity); }
            bytes.fill(0);
            self.point(end,stop)?;
            let size = native::existing_app_macl(fd.as_fd(), &mut bytes).map_err(native_error)?;
            if size == 0 { return Err(AdmissionFailure::Identity); }
            let stable = SnapshotData::from_observed_bytes_data(&bytes[..size]).ok_or(AdmissionFailure::Bounds)?;
            if initial_size != 0 && first != stable { return Err(AdmissionFailure::Identity); }
            (after, stable)
        } else {
            (initial, first)
        };
        self.records[index].identity = Some(identity);
        self.bundle_metadata[0] = Some((identity, captured));
        self.check_name(index,end,stop)
    }
    fn chain(&mut self, path: &Path, end: Instant, stop: &watch::Receiver<bool>) -> Result<usize> {
        let bytes = path.as_os_str().as_bytes();
        if bytes.first() != Some(&b'/') || bytes.len() > 4096 { return Err(AdmissionFailure::Bounds); }
        let mut parent = self.open(None, "/", true, end, stop)?;
        for name in bytes[1..].split(|b| *b == b'/') {
            if name.is_empty() || name == b"." || name == b".." { return Err(AdmissionFailure::Bounds); }
            let name = std::str::from_utf8(name).map_err(native_error)?;
            parent = self.open(Some(parent), name, true, end, stop)?;
        }
        Ok(parent)
    }
    fn read(&self, index: usize, size: u64, collect: bool, end: Instant, stop: &watch::Receiver<bool>) -> Result<(String, Vec<u8>)> {
        use sha2_11::Digest as _;
        if size > 512 * 1024 * 1024 || (collect && size > crate::macos_install_record::MANIFEST_LIMIT as u64) { return Err(AdmissionFailure::Bounds); }
        let fd = self.fd(index)?; native::no_xattrs(fd.as_fd()).map_err(native_error)?;
        if self.records[index].identity.is_none_or(|id| id.size < 0 || id.size as u64 != size) { return Err(AdmissionFailure::Inventory); }
        let mut hash = sha2_11::Sha256::new(); let mut bytes = Vec::new(); let mut count = 0u64; let mut block = [0u8; 65536];
        loop {
            let n = read_runtime_block(|| self.point(end, stop), || unistd::read(fd, &mut block))?;
            if n == 0 { break; }
            count = count.checked_add(n as u64).ok_or(AdmissionFailure::Bounds)?;
            if count > size { return Err(AdmissionFailure::Inventory); }
            hash.update(&block[..n]); if collect { bytes.extend_from_slice(&block[..n]); }
        }
        if count != size { return Err(AdmissionFailure::Inventory); }
        self.check_name(index, end, stop)?;
        Ok((hex_encode(&hash.finalize()), bytes))
    }
    fn close(&mut self, index: usize, expired:&mut dyn FnMut(&Self)->bool) -> bool {
        // A failed final metadata POST vetoes success but never skips the one
        // permitted consuming close. The SAME owner clock is checked after the
        // added metadata read; a late read cannot permit a close successor.
        let metadata_ok=self.records[index].state!=State::Owned || self.records[index].fd.is_none()
            || self.bundle_metadata_post_with(index,&mut ||
                if expired(self){Err(AdmissionFailure::Deadline)}else{Ok(())}).is_ok();
        if self.records[index].state==State::Owned && self.records[index].fd.is_some() && expired(self) {self.unknown=true;return false;}
        let record = &mut self.records[index];
        match record.state {
            State::Reserved => record.state = State::NoHandle,
            State::Owned => {
                record.state = State::Closing;
                match record.fd.take().map(unistd::close) {
                    Some(Ok(())) => record.state = State::Closed,
                    _ => { record.state = State::Unknown; self.unknown = true; }
                }
            }
            State::NoHandle | State::Closed => {}
            _ => self.unknown = true,
        }
        if !metadata_ok {self.unknown=true;}
        if !self.unknown && self.retained_bundle_metadata.is_some_and(|(original, _, _)| original == index) {
            self.retained_bundle_metadata = None;
        }
        !self.unknown
    }
    fn walk(&mut self, parent: usize, relative: &str, files: &BTreeMap<String, PayloadFile>, directories: &BTreeSet<String>,
        observed: &mut BTreeSet<String>, selection: &VerifiedRuntime, depth: usize, end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        if depth > budget::WALK_DEPTH { return Err(AdmissionFailure::Bounds); }
        let mut buffer = [0u8; 65536]; let mut local = BTreeSet::new();
        loop {
            self.point(end, stop)?;
            let used = native::directory_block(self.fd(parent)?.as_fd(), &mut buffer).map_err(native_error)?;
            if used == 0 { break; }
            let mut offset = 0;
            while offset < used {
                if used - offset < 11 { return Err(AdmissionFailure::Inventory); }
                // The observer may inspect link metadata; payload rosters may
                // not, including the otherwise skipped manifest entry.
                if !matches!(buffer[offset+8], nix::libc::DT_DIR | nix::libc::DT_REG) { return Err(AdmissionFailure::Inventory); }
                let inode = u64::from_ne_bytes(buffer[offset..offset+8].try_into().map_err(native_error)?);
                let length = usize::from(u16::from_ne_bytes([buffer[offset+9],buffer[offset+10]]));
                let next = offset.checked_add(11+length).filter(|n| *n <= used).ok_or(AdmissionFailure::Inventory)?;
                let name = std::str::from_utf8(&buffer[offset+11..next]).map_err(native_error)?.to_owned(); offset = next;
                if name == "." || name == ".." { continue; }
                if name.contains('/') || inode == 0 || !local.insert(name.clone()) { return Err(AdmissionFailure::Inventory); }
                let path = if relative.is_empty() { name.clone() } else { format!("{relative}/{name}") };
                if !runtime::safe_macos_runtime_path(&path) { return Err(AdmissionFailure::Inventory); }
                if path == "manifest.json" { continue; }
                if observed.len() >= crate::macos_install_record::ENTRY_LIMIT || !observed.insert(path.clone()) { return Err(AdmissionFailure::Bounds); }
                let directory = directories.contains(&path);
                if !directory && !files.contains_key(&path) { return Err(AdmissionFailure::Inventory); }
                let index = self.open(Some(parent), &name, directory, end, stop)?;
                let id = self.records[index].identity.ok_or(AdmissionFailure::Identity)?;
                let history_executable=history_runtime::provider_inventory_mode(&path,files.get(&path))?;
                if id.ino != inode || id.gid != 0 || id.mode & 0o7777 != if directory || path == "python/bin/python3"
                    || history_executable || crate::macos_store_runtime::executable(&path) { 0o555 } else { 0o444 } {
                    return Err(AdmissionFailure::Ownership);
                }
                native::no_xattrs(self.fd(index)?.as_fd()).map_err(native_error)?;
                if directory { self.walk(index, &path, files, directories, observed, selection, depth+1, end, stop)?; }
                else {
                    let expected = files.get(&path).ok_or(AdmissionFailure::Inventory)?;
                    if self.read(index, expected.size, false, end, stop)?.0 != expected.sha256 { return Err(AdmissionFailure::Inventory); }
                    history_runtime::provider_observed(self,&path,index,Some(expected))?;
                    if self.push_helper_required && path==push_helper_name(selection) {
                        if self.push_helper.is_some() || expected.size==0 || expected.size>64*1024 {return Err(AdmissionFailure::Inventory)}
                        self.push_helper=Some(index);
                    }
                    if self.fetch_helper_required && path==fetch_helper_name(selection) {
                        if self.fetch_helper.is_some() || expected.size==0 || expected.size>64*1024 {return Err(AdmissionFailure::Inventory)}
                        self.fetch_helper=Some(index);
                    }
                    if self.tool_ca_required && path=="github-ca.pem" {
                        if self.tool_ca.is_some() || expected.size==0 || expected.size>512*1024 {return Err(AdmissionFailure::Inventory);}
                        self.tool_ca=Some((index,expected.size,expected.sha256.clone()));
                    }
                }
                if let Some(store) = &mut self.store { store.observed(&path, index)?; }
                // Original records survive every close. Keep the launch roots
                // and their ancestors; other inspected payloads need no live fd
                // because verified root ownership/ACL ancestry forbids mutation.
                let absolute = selection.cwd.join(&path);
                let retain = [&selection.python, &selection.core, &selection.bootstrap].iter().any(|p| p.starts_with(&absolute))
                    || history_runtime::provider_retained(self,&path)
                    || self.tool_ca_required && path=="github-ca.pem"
                    || self.fetch_helper_required && path==fetch_helper_name(selection)
                    || self.push_helper_required && path==push_helper_name(selection)
                    || self.store.is_some() && store_runtime::retained(&path);
                if !retain {
                    self.point(end, stop)?;
                    if !self.close(index,&mut |book|book.point(end,stop).is_err()) { self.note_acl(AdmissionFailure::Unknown, Instant::now()); return Err(AdmissionFailure::Unknown); }
                    self.point(end, stop)?; // A late real consuming return never renews work.
                }
            }
        }
        self.check_name(parent, end, stop)
    }
    fn fixed_code_mode(&self, index: usize, mode: u16, end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        self.point(end, stop)?;
        let id=self.records.get(index).and_then(|record|record.identity).ok_or(AdmissionFailure::Identity)?;
        if id.uid!=0 || id.gid!=0 || id.flags!=0 || id.mode&0o7777!=mode {return Err(AdmissionFailure::Ownership);}
        native::no_xattrs(self.fd(index)?.as_fd()).map_err(native_error)?;
        self.check_name(index,end,stop)
    }
    fn fixed_code_group(&mut self, outer_contents: usize, contents: usize,
        layout: crate::macos_install_record::CodeLayout, end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        // Fixed names, the same retained Book and the same original clock/ACL
        // budget. This is roster/identity admission, not another lifecycle.
        for (root,names,mode) in [
            (outer_contents,&["MacOS","mrk-macos-entry"][..],0o555),
            (contents,&["Helpers","mrk-android-register"][..],0o555),
            (contents,&["Library","LaunchDaemons","dev.mobile-release-kit.desktop.android-register.plist"][..],0o444),
        ] {
            let mut parent=root;
            for (position,name) in names.iter().enumerate() {
                let directory=position+1<names.len();
                parent=self.open(Some(parent),name,directory,end,stop)?;
                self.fixed_code_mode(parent,if directory{0o555}else{mode},end,stop)?;
            }
            if mode==0o444 {
                let expected=include_bytes!("../../macos-installed-inputs/dev.mobile-release-kit.desktop.android-register.plist");
                let (_,body)=self.read(parent,expected.len() as u64,true,end,stop)?;
                if body!=expected {return Err(AdmissionFailure::Inventory);}
            }
        }
        let frameworks=self.open(Some(contents),"Frameworks",true,end,stop)?;
        self.fixed_code_mode(frameworks,0o555,end,stop)?;
        let names: &[&str]=match layout {
            crate::macos_install_record::CodeLayout::OrdinaryImage =>
                &["libmrk_desktop_image.dylib","libmrk_resident_image.dylib"],
            crate::macos_install_record::CodeLayout::ObserverExecutable => &["libmrk_resident_image.dylib"],
        };
        let mut seen=0u8;let mut buffer=[0u8;65536];
        loop {
            self.point(end,stop)?;
            let used=native::directory_block(self.fd(frameworks)?.as_fd(),&mut buffer).map_err(native_error)?;
            if used==0 {break;}
            if used>buffer.len() {return Err(AdmissionFailure::Bounds);}
            let mut offset=0;
            while offset<used {
                if used-offset<11 {return Err(AdmissionFailure::Inventory);}
                let inode=u64::from_ne_bytes(buffer[offset..offset+8].try_into().map_err(native_error)?);
                let kind=buffer[offset+8];
                let length=usize::from(u16::from_ne_bytes([buffer[offset+9],buffer[offset+10]]));
                let next=offset.checked_add(11+length).filter(|n|*n<=used).ok_or(AdmissionFailure::Inventory)?;
                let name=std::str::from_utf8(&buffer[offset+11..next]).map_err(native_error)?;
                offset=next;
                if name=="." || name==".." {continue;}
                let position=names.iter().position(|expected|*expected==name).ok_or(AdmissionFailure::Inventory)?;
                let bit=1u8<<position;
                if inode==0 || kind!=nix::libc::DT_REG || seen&bit!=0 {return Err(AdmissionFailure::Inventory);}
                seen|=bit;
                let image=self.open(Some(frameworks),name,false,end,stop)?;
                self.fixed_code_mode(image,0o555,end,stop)?;
                if self.records[image].identity.is_none_or(|id|id.ino!=inode) {return Err(AdmissionFailure::Identity);}
            }
        }
        if seen!=(1u8<<names.len())-1 {return Err(AdmissionFailure::Inventory);}
        self.check_name(frameworks,end,stop)
    }
    // Private factoring of the existing installed-app proof, not a Resources
    // capability. FixedSupport uses the SAME retained Contents ancestor.
    fn protected_app_once(&mut self, end: Instant, stop: &watch::Receiver<bool>) -> Result<ProtectedApp> {
        self.protected_app_with_records(8256,end,stop)
    }
    fn protected_app_with_records(&mut self, records: usize, end: Instant, stop: &watch::Receiver<bool>) -> Result<ProtectedApp> {
        if !self.inspection_ready() { return Err(AdmissionFailure::AlreadyUsed); }
        // Diagnostic DATA only: callers outside inspect() never report it.
        self.inspection_phase = inspection_phase::Phase::ProtectedProfile;
        let layout=installed_code_layout()?;
        // A full runtime walk reserves its larger ledger before entering here.
        // A fixed identity check retains only the capacity its own proof needs.
        self.records.try_reserve_exact(records).map_err(native_error)?; self.started = true;
        self.point(end, stop)?; native::real_user().map_err(native_error)?; self.point(end, stop)?;
        // A user-writable drag-copy or checkout app cannot select this runtime.
        let executable = Path::new(crate::macos_install_paths::PAYLOAD_EXECUTABLE);
        if std::env::current_exe().map_err(native_error)? != executable { return Err(AdmissionFailure::Ownership); }
        // Explicit retained role indices, never "payload.parent == install".
        self.inspection_phase = inspection_phase::Phase::ProtectedInstallRoot;
        let install = self.chain(Path::new(crate::macos_install_paths::INSTALL_ROOT), end, stop)?;
        self.inspection_phase = inspection_phase::Phase::ProtectedBundleOpen;
        let entry = self.open(Some(install), crate::macos_install_paths::APP_NAME, true, end, stop)?;
        let outer_contents = self.open(Some(entry), "Contents", true, end, stop)?;
        let helpers = self.open(Some(outer_contents), "Helpers", true, end, stop)?;
        let payload = self.open(Some(helpers), crate::macos_install_paths::PAYLOAD_NAME, true, end, stop)?;
        self.inspection_phase = inspection_phase::Phase::ProtectedEntryAttributes;
        self.initial_entry_attributes(entry,end,stop)?;
        self.inspection_phase = inspection_phase::Phase::ProtectedPayloadAttributes;
        self.installed_attributes(payload,end,stop)?;
        self.inspection_phase = inspection_phase::Phase::ProtectedBinary;
        let contents = self.open(Some(payload), "Contents", true, end, stop)?;
        let app_parent = self.open(Some(contents), "MacOS", true, end, stop)?;
        let binary = self.open(Some(app_parent), "mobile-release-kit-desktop", false, end, stop)?;
        let id = self.records[binary].identity.ok_or(AdmissionFailure::Identity)?;
        if id.gid != 0 || id.mode & 0o7777 != 0o555 { return Err(AdmissionFailure::Ownership); }
        native::no_xattrs(self.fd(binary)?.as_fd()).map_err(native_error)?;
        self.inspection_phase = inspection_phase::Phase::ProtectedCodeGroup;
        self.fixed_code_group(outer_contents,contents,layout,end,stop)?;
        Ok(ProtectedApp { install, entry, payload, contents })
    }
    fn inspect(&mut self, selection: &VerifiedRuntime, end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        if !self.inspection_ready(){return Err(AdmissionFailure::AlreadyUsed);}
        self.inspection_phase = inspection_phase::Phase::RecordReservation;
        self.records.try_reserve_exact(crate::macos_install_record::RUNTIME_RECORD_LIMIT).map_err(native_error)?;
        if (self.upload_key_inspection||self.initialization_agent_inspection||self.workflow_edit_agent_inspection)&&self.records.capacity()>crate::macos_install_record::RUNTIME_RECORD_LIMIT{return Err(AdmissionFailure::Bounds);}
        self.inspection_phase = inspection_phase::Phase::ProtectedApplication;
        self.protected_app_once(end, stop)?;
        self.inspection_phase = inspection_phase::Phase::RuntimeRoot;
        if selection.cwd != runtime_root() { return Err(AdmissionFailure::Inventory); }
        let root = self.chain(&selection.cwd, end, stop)?;
        let id = self.records[root].identity.ok_or(AdmissionFailure::Identity)?;
        if id.gid != 0 || id.mode & 0o7777 != 0o555 { return Err(AdmissionFailure::Ownership); }
        self.inspection_phase = inspection_phase::Phase::RuntimeRootAttributes;
        native::no_xattrs(self.fd(root)?.as_fd()).map_err(native_error)?;
        self.inspection_phase = inspection_phase::Phase::ManifestOpen;
        let manifest = self.open(Some(root), "manifest.json", false, end, stop)?;
        let id = self.records[manifest].identity.ok_or(AdmissionFailure::Identity)?;
        if id.gid != 0 || id.mode & 0o7777 != 0o444 { return Err(AdmissionFailure::Ownership); }
        let size = u64::try_from(self.records[manifest].identity.ok_or(AdmissionFailure::Identity)?.size).map_err(native_error)?;
        self.inspection_phase = inspection_phase::Phase::ManifestRead;
        let (hash, bytes) = self.read(manifest, size, true, end, stop)?;
        if Some(hash.as_str()) != option_env!("MRK_BUNDLED_RUNTIME_MANIFEST_SHA256") { return Err(AdmissionFailure::Inventory); }
        self.inspection_phase = inspection_phase::Phase::ManifestDecode;
        let manifest: Manifest = serde_json::from_value(crate::protocol::strict_macos_runtime_manifest_json(&bytes).map_err(native_error)?).map_err(native_error)?;
        self.inspection_phase = inspection_phase::Phase::Inventory;
        if manifest.schema_version != 1 || manifest.protocol != PROTOCOL || manifest.core_version != runtime::CORE_VERSION
            || !crate::macos_build_profile::MacBuildTarget::matches_compiled(&manifest.target) || manifest.protocol_sha256 != PROTOCOL_SHA
            || option_env!("MRK_BUNDLED_PROTOCOL_SHA256") != Some(PROTOCOL_SHA)
            || manifest.files.is_empty() || manifest.files.len() > crate::macos_install_record::FILE_LIMIT
            || digest(&serde_json::to_vec(&manifest.files).map_err(native_error)?) != manifest.inventory_sha256 { return Err(AdmissionFailure::Inventory); }
        if self.history_nomination.is_some()||self.upload_key_inspection||self.initialization_agent_inspection||self.workflow_edit_agent_inspection{history_runtime::history_manifest_reserve(&manifest.files)?;}
        let store_present = crate::macos_store_runtime::validate(manifest.files.iter()
            .map(|file| (file.path.as_str(), file.size))).map_err(|_| AdmissionFailure::Inventory)?;
        if self.store.is_some() && !store_present { return Err(AdmissionFailure::Inventory); }
        let mut files = BTreeMap::new(); let mut directories = BTreeSet::new(); let mut folded = BTreeSet::new(); let mut total = 0u64;
        let mut previous = String::new();
        for file in manifest.files {
            if !runtime::safe_macos_runtime_path(&file.path) || !file.path.is_ascii() || file.path == "manifest.json" || !sha(&file.sha256)
                || file.path <= previous || file.size > 512*1024*1024 { return Err(AdmissionFailure::Inventory); }
            total = total.checked_add(file.size).ok_or(AdmissionFailure::Bounds)?;
            if total > if store_present { 512*1024*1024 } else { 1024*1024*1024 }
                || (file.path == "core.zip" && file.sha256 != manifest.core_sha256) { return Err(AdmissionFailure::Inventory); }
            previous = file.path.clone(); let mut name = file.path.as_str();
            while let Some((parent, _)) = name.rsplit_once('/') {
                if (self.upload_key_inspection||self.initialization_agent_inspection||self.workflow_edit_agent_inspection)&&!directories.contains(parent)&&directories.len()>=crate::macos_install_record::ENTRY_LIMIT{return Err(AdmissionFailure::Bounds);}
                history_runtime::history_prefix_insert_allowed(self,directories.len(),directories.contains(parent))?;
                directories.insert(parent.to_owned()); name = parent;
            }
            files.insert(file.path.clone(), file);
        }
        for required in runtime::REQUIRED_RUNTIME_RESOURCES { if !files.contains_key(required) { return Err(AdmissionFailure::Inventory); } }
        // This closed new profile must find its actual fixed bootstrap BEFORE
        // claiming the child. The historical mandatory roster stays unchanged.
        if selection.bootstrap == selection.cwd.join("git_read_bootstrap.py") && !files.contains_key("git_read_bootstrap.py") {
            return Err(AdmissionFailure::Inventory);
        }
        if selection.bootstrap == selection.cwd.join("git_local_bootstrap.py") && !files.contains_key("git_local_bootstrap.py") {
            return Err(AdmissionFailure::Inventory);
        }
        if self.push_helper_required && (selection.bootstrap!=selection.cwd.join(push_worker_name(selection))
            || !files.contains_key(push_worker_name(selection)) || !files.contains_key(push_helper_name(selection))
            || !self.tool_ca_required || self.fetch_helper_required) {return Err(AdmissionFailure::Inventory)}
        if self.fetch_helper_required && (selection.bootstrap!=selection.cwd.join(fetch_worker_name(selection))
            || !files.contains_key(fetch_worker_name(selection)) || !files.contains_key(fetch_helper_name(selection))
            || !self.tool_ca_required || self.push_helper_required) {return Err(AdmissionFailure::Inventory)}
        if self.history_nomination.is_some() && (!files.contains_key("tools/gh") || !files.contains_key("github_history_bootstrap.py")){
            return Err(AdmissionFailure::Inventory);
        }
        for name in files.keys().chain(directories.iter()) {
            if !folded.insert(name.to_ascii_lowercase()) { return Err(AdmissionFailure::Inventory); }
        }
        self.inspection_phase = inspection_phase::Phase::PayloadWalk;
        let mut observed = BTreeSet::new(); self.walk(root, "", &files, &directories, &mut observed, selection, 0, end, stop)?;
        self.inspection_phase = inspection_phase::Phase::FinalValidation;
        if observed.len() != files.len() + directories.len() { return Err(AdmissionFailure::Inventory); }
        if self.store.as_ref().is_some_and(|store| !store.complete()) { return Err(AdmissionFailure::Inventory); }
        if self.fetch_helper_required && (self.fetch_helper.is_none() || self.tool_ca.is_none()){return Err(AdmissionFailure::Inventory)}
        if self.push_helper_required && (self.push_helper.is_none() || self.tool_ca.is_none()){return Err(AdmissionFailure::Inventory)}
        self.point(end, stop)?; self.inspected = true; Ok(())
    }
    fn prepare(&mut self, end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        if !self.inspected || self.prepared || !self.admission_custody_ready() { return Err(AdmissionFailure::AlreadyUsed); }
        self.point(end, stop)?; native::real_user().map_err(native_error)?;
        for (index, record) in self.records.iter().enumerate() {
            if record.state == State::Owned { self.check_name(index, end, stop)?; }
        }
        self.point(end, stop)?; self.prepared = true; Ok(())
    }
    fn settle(&mut self, expired: &mut dyn FnMut(Option<(AdmissionFailure, Instant)>) -> bool) -> CloseOutcome {
        #[cfg(not(feature = "macos-android-registration-helper"))]
        let gate=self.registration_gate.clone();
        #[cfg(not(feature = "macos-android-registration-helper"))]
        let removal=self.removal_gate.clone();
        #[cfg(not(feature = "macos-android-registration-helper"))]
        let cleanup_parent=Cell::new(false);
        let mut expired=|first|{
            #[cfg(not(feature = "macos-android-registration-helper"))]
            let verdict=Self::merge_cleanup_data(
                gate.as_ref().map_or(AppRemovalCleanup::Allowed,|gate|gate.source_cleanup_verdict(first)),
                removal.as_ref().map_or(AppRemovalCleanup::Allowed,|gate|gate.source_cleanup_verdict(first)));
            #[cfg(not(feature = "macos-android-registration-helper"))]
            let source_expired=verdict!=AppRemovalCleanup::Allowed;
            #[cfg(feature = "macos-android-registration-helper")]
            let source_expired=false;
            let owner_expired=expired(first);
            #[cfg(not(feature = "macos-android-registration-helper"))]
            cleanup_parent.set(verdict==AppRemovalCleanup::ParentClock && !owner_expired);
            source_expired || owner_expired
        };
        let first = self.first_failure();
        let denied = expired(first); // Also publish around native poisoned/early returns.
        if self.closed || self.android_acl.is_some() { return CloseOutcome::Unknown; }
        match (self.acl_entered, &self.acl) {
            (true, Some(cell)) => match cell.try_borrow_mut() {
                Ok(mut acl) => {
                    if !denied {
                        #[cfg(not(feature = "macos-android-registration-helper"))]
                        let parent_veto=Cell::new(false);
                        let _ = acl.release(&mut |native| {
                            let denied=expired(earliest_failure(first,self.source_acl_first(native)));
                            #[cfg(not(feature = "macos-android-registration-helper"))]
                            if denied && native.is_none() && cleanup_parent.get(){parent_veto.set(true);}
                            denied
                        });
                        #[cfg(not(feature = "macos-android-registration-helper"))]
                        if parent_veto.get(){self.remember_acl_parent_veto(acl.first_failure());}
                    }
                    if let Some((failure,at))=self.source_acl_first(acl.first_failure()){self.note_acl(failure,at);}
                },
                Err(_) => { self.invalid_acl(); },
            },
            (false, None) if !self.started && self.records.is_empty() => {},
            _ => { self.invalid_acl(); },
        }
        let _ = expired(self.first_failure());
        // A native failure never suppresses a separately permitted original FD
        // consume. Expiry retains positive records; there is no retry/Drop path.
        for index in (0..self.records.len()).rev() {
            if self.records[index].state == State::Owned {
                if expired(self.first_failure()) { continue; }
                if !self.close(index,&mut |book|expired(book.first_failure())) { self.note_acl(AdmissionFailure::Unknown, Instant::now()); }
                let _ = expired(self.first_failure()); // Record a late real return, never renew its owner.
            } else { self.close(index,&mut |_|false); }
        }
        self.closed = true; if self.settled() { CloseOutcome::Settled } else { CloseOutcome::Unknown }
    }
    fn settled(&self) -> bool {
        #[cfg(not(feature = "macos-android-registration-helper"))]
        if self.removal_gate.as_ref().is_some_and(|gate|gate.source_cleanup_expired(None)){return false;}
        #[cfg(not(feature = "macos-android-registration-helper"))]
        if self.registration_gate.as_ref().is_some_and(|gate|gate.source_has_removal_cutoff()
            && gate.source_cleanup_verdict(None)!=AppRemovalCleanup::Allowed){return false;}
        self.closed && !self.unknown && self.common_settled() && self.records.iter().all(|r|
        r.fd.is_none() && matches!(r.state, State::NoHandle | State::Closed))
        && self.android_acl.as_ref().is_none_or(|audit|audit.try_lock().is_ok_and(|audit|audit.settled())) }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Manifest { schema_version: u32, protocol: u32, core_version: String, target: String, core_sha256: String,
    protocol_sha256: String, inventory_sha256: String, files: Vec<PayloadFile> }
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PayloadFile { path: String, sha256: String, size: u64 }

// Distinct sealed input and slot types; no passive→edit or cross-domain conversion.
// The whole registered Book is moved only by the existing owner's transfer.
macro_rules! slots {
    ($slots:ident, $capability:ident, $profile:ty) => {
        pub(crate) struct $slots { inspection: Option<Book>, acquisition: Option<$capability>, selection: Option<VerifiedRuntime>, settlement: bool }
        pub(crate) struct $capability { original: Book, selection: VerifiedRuntime, claimed: bool, no_effect: bool }
        impl $capability {
            pub(crate) fn prepare_once(&mut self, end: Instant, stop: &watch::Receiver<bool>) -> Result<&VerifiedRuntime> {
                self.prepare_once_observed(end, stop, &mut |_| {})
            }
            pub(crate) fn prepare_once_observed(&mut self, end: Instant, stop: &watch::Receiver<bool>,
                publish: &mut dyn FnMut(Option<(AdmissionFailure, Instant)>)) -> Result<&VerifiedRuntime> {
                let result = if self.claimed { Err(AdmissionFailure::AlreadyUsed) } else { self.original.prepare(end, stop) };
                // G1: a non-ACL return has its own actual F. Capture before
                // first_failure (which can note Unknown) or the owner callback;
                // retain it in the SAME original latch with any earlier ACL F.
                if let Err(failure) = &result {
                    let detected_at = Instant::now();
                    self.original.note_acl(*failure, detected_at);
                }
                publish(self.original.first_failure()); // Original native return, before any later owner borrow/join.
                result?; Ok(&self.selection)
            }
            pub(crate) fn claim_once(&mut self) -> Result<()> {
                if self.claimed || !self.original.prepared || !self.original.admission_custody_ready() { return Err(AdmissionFailure::AlreadyUsed); }
                self.claimed = true; Ok(())
            }
            pub(crate) fn record_closed_spawn_gate(&mut self) { self.no_effect = true; }
        }
        impl $slots {
            pub(crate) fn new() -> Self { Self { inspection: Some(Book::new()), acquisition: None, selection: None, settlement: false } }
            pub(crate) fn never_started(&self) -> bool { !self.settlement && self.selection.is_none() && self.acquisition.is_none()
                && self.inspection.as_ref().is_some_and(Book::never_started) }
            pub(crate) fn arm_acl_once(&mut self, end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
                if !self.never_started() { return Err(AdmissionFailure::AlreadyUsed); }
                self.inspection.as_mut().ok_or(AdmissionFailure::Unknown)?.arm_acl_once(end, stop)
            }
            pub(crate) fn first_failure(&self) -> Option<(AdmissionFailure, Instant)> {
                match (&self.inspection, &self.acquisition) {
                    (Some(b), None) => b.first_failure(), (None, Some(c)) => c.original.first_failure(),
                    _ => Some((AdmissionFailure::Unknown, Instant::now())),
                }
            }
            pub(crate) fn retained_original_count(&self)->Option<usize>{
                if self.settlement{return None;}
                match (&self.inspection,&self.acquisition){
                    (Some(book),None)=>book.retained_original_count(),
                    (None,Some(capability))=>capability.original.retained_original_count(),_=>None,
                }
            }
            pub(crate) fn retained_bytes(&self) -> Option<usize> {
                let mut bytes = std::mem::size_of::<Self>();
                match (&self.inspection, &self.acquisition) {
                    (Some(b), None) => { bytes = bytes.checked_add(b.retained_heap_bytes()?)?; },
                    (None, Some(c)) if self.selection.is_none() => {
                        bytes = bytes.checked_add(c.original.retained_heap_bytes()?)?.checked_add(selection_heap_bytes(&c.selection)?)?;
                    },
                    _ => return None,
                }
                if let Some(selected) = &self.selection { bytes = bytes.checked_add(selection_heap_bytes(selected)?)?; }
                Some(bytes)
            }
            pub(crate) fn inspect_once(&mut self, profile: $profile, end: Instant, stop: &watch::Receiver<bool>) -> std::result::Result<VerifiedRuntime, BridgeError> {
                if self.settlement || self.selection.is_some() || self.acquisition.is_some()
                    || !self.inspection.as_ref().is_some_and(Book::inspection_ready) { return Err(BridgeError::cleanup_unknown()); }
                self.selection = Some(profile.selection()?);
                let selection = self.selection.as_ref().ok_or_else(BridgeError::cleanup_unknown)?;
                let book = self.inspection.as_mut().ok_or_else(BridgeError::cleanup_unknown)?;
                book.inspect(selection, end, stop).map_err(|failure| {
                    // Fixed step only. Diagnostics cannot change failure/finality;
                    // an unavailable sink is ignored and no retry is introduced.
                    // The same step is also kept in the visible public reason,
                    // because LaunchServices discards an ordinary app's stderr.
                    let phase = book.inspection_phase;
                    runtime_inspection_error(phase.report(failure, &mut std::io::stderr()), phase)
                })?;
                Ok(VerifiedRuntime { python: selection.python.clone(), bootstrap: selection.bootstrap.clone(), core: selection.core.clone(), cwd: selection.cwd.clone() })
            }
            pub(crate) fn transfer_once(&mut self) -> Result<()> {
                if self.settlement || self.acquisition.is_some() || self.selection.is_none()
                    || !self.inspection.as_ref().is_some_and(|b| b.inspected && b.admission_custody_ready()) { return Err(AdmissionFailure::AlreadyUsed); }
                let selection = self.selection.take().ok_or(AdmissionFailure::Unknown)?;
                let original = match self.inspection.take() { Some(b) => b, None => { self.selection = Some(selection); return Err(AdmissionFailure::Unknown); } };
                self.acquisition = Some($capability { original, selection, claimed: false, no_effect: false }); Ok(())
            }
            pub(crate) fn capability(&mut self) -> Result<&mut $capability> {
                if self.settlement { return Err(AdmissionFailure::AlreadyUsed); } self.acquisition.as_mut().ok_or(AdmissionFailure::AlreadyUsed)
            }
            pub(crate) fn no_child_effect(&self) -> bool { match (&self.inspection, &self.acquisition) {
                (Some(_), None) => true, (None, Some(c)) => !c.claimed || c.no_effect, _ => false } }
            pub(crate) fn mark_interrupted(&mut self) {
                if let Some(b) = &mut self.inspection { b.unknown = true; }
                if let Some(c) = &mut self.acquisition { c.original.unknown = true; }
            }
            pub(crate) fn settle_originals(&mut self, expired: &mut dyn FnMut(Option<(AdmissionFailure, Instant)>) -> bool) -> CloseOutcome {
                if self.settlement { return CloseOutcome::Unknown; } self.settlement = true;
                match (&mut self.inspection, &mut self.acquisition) {
                    (Some(b), None) => b.settle(expired), (None, Some(c)) => c.original.settle(expired), _ => CloseOutcome::Unknown }
            }
            pub(crate) fn settled(&self) -> bool { self.settlement && match (&self.inspection, &self.acquisition) {
                (Some(b), None) => b.settled(), (None, Some(c)) => c.original.settled(), _ => false } }
        }
    }
}
slots!(PassiveRuntimeSlots, PassiveInstalledRuntime, runtime::PassiveInstalledProfile);
slots!(GitHubReadOnlyRuntimeSlots, GitHubReadOnlyInstalledRuntime, runtime::GitHubReadOnlyInstalledProfile);
slots!(GitHubAuthRuntimeSlots, GitHubAuthInstalledRuntime, runtime::GitHubAuthInstalledProfile);
slots!(GitHubDeviceRuntimeSlots, GitHubDeviceInstalledRuntime, runtime::GitHubDeviceInstalledProfile);
slots!(GitReadRuntimeSlots, GitReadInstalledRuntime, runtime::GitReadInstalledProfile);
#[path = "git_read_runtime_macos.rs"]
mod git_read_runtime;
slots!(GitLocalRuntimeSlots, GitLocalInstalledRuntime, runtime::GitLocalInstalledProfile);
#[path = "git_local_runtime_macos.rs"]
mod git_local_runtime;
// Distinct SOURCE original, not a Setup or GitRead slot. The existing fixed
// github_setup_bootstrap.py inventory row is required for every Book inspection.
slots!(VersionAllocationSourceRuntimeSlots, VersionAllocationSourceInstalledRuntime, runtime::VersionAllocationSourceInstalledProfile);
impl VersionAllocationSourceRuntimeSlots {
    pub(crate) fn working_reservation_bytes() -> Option<usize> {
        crate::macos_history_inventory::code_storage_bytes(std::mem::size_of::<Record>(),
            native::vault_filesystem::SNAPSHOT_FRAME_BYTES)?;
        crate::macos_history_inventory::CODE_CONTROL_RESERVE.checked_add(std::mem::size_of::<Self>())?
            .checked_add(128 * 1024)
    }
    pub(crate) fn reserve_once(&mut self) -> Result<usize> {
        if !self.never_started() { return Err(AdmissionFailure::AlreadyUsed); }
        let records = crate::macos_install_record::RUNTIME_RECORD_LIMIT;
        let original = self.inspection.as_mut().ok_or(AdmissionFailure::Unknown)?;
        if original.records.capacity() != 0 { return Err(AdmissionFailure::AlreadyUsed); }
        original.records.try_reserve_exact(records).map_err(native_error)?;
        if original.records.capacity() > records { return Err(AdmissionFailure::Bounds); }
        Self::working_reservation_bytes().ok_or(AdmissionFailure::Bounds)
    }
    pub(crate) fn source_runtime_fd_bound() -> usize { MAC_RUNTIME_FDS }
}
impl VersionAllocationSourceInstalledRuntime {
    pub(crate) fn post_original(&mut self, end: Instant, stop: &watch::Receiver<bool>,
        publish: &mut dyn FnMut(Option<(AdmissionFailure, Instant)>)) -> Result<()> {
        let result = (|| {
            if !self.original.inspected || !self.original.prepared || !self.original.admission_custody_ready() {
                return Err(AdmissionFailure::AlreadyUsed);
            }
            self.original.point(end, stop)?;
            native::real_user().map_err(native_error)?;
            for (index, record) in self.original.records.iter().enumerate() {
                if record.state == State::Owned { self.original.check_name(index, end, stop)?; }
            }
            self.original.point(end, stop)
        })();
        if let Err(failure) = result.as_ref() { self.original.note_acl(*failure, Instant::now()); }
        publish(self.original.first_failure()); result
    }
}

#[path = "github_auth_runtime_macos.rs"]
mod github_auth_runtime;
#[path = "github_device_runtime_macos.rs"]
mod github_device_runtime;
slots!(GitHubPreflightRuntimeSlots, GitHubPreflightInstalledRuntime, runtime::GitHubPreflightInstalledProfile);
slots!(GitHubSetupRuntimeSlots, GitHubSetupInstalledRuntime, runtime::GitHubSetupInstalledProfile);
slots!(GitHubReleaseRuntimeSlots, GitHubReleaseInstalledRuntime, runtime::GitHubReleaseInstalledProfile);
slots!(ConfigurationRuntimeSlots, ConfigurationInstalledRuntime, runtime::ConfigurationInstalledProfile);
slots!(GitHubWorkflowRuntimeSlots, GitHubWorkflowInstalledRuntime, runtime::GitHubWorkflowInstalledProfile);
slots!(ProjectInitializationRuntimeSlots, ProjectInitializationInstalledRuntime, runtime::ProjectInitializationInstalledProfile);
#[path = "workflow_edit_runtime_macos.rs"]
mod workflow_edit_agent;

#[path = "initialization_runtime_macos.rs"]
mod initialization_runtime;
slots!(ProjectIdentityRuntimeSlots, ProjectIdentityInstalledRuntime, runtime::ProjectIdentityInstalledProfile);
slots!(MetadataTextRuntimeSlots, MetadataTextInstalledRuntime, runtime::MetadataTextInstalledProfile);
slots!(MetadataImagesRuntimeSlots, MetadataImagesInstalledRuntime, runtime::MetadataImagesInstalledProfile);
slots!(ReleaseVersionRuntimeSlots, ReleaseVersionInstalledRuntime, runtime::ReleaseVersionInstalledProfile);
impl ReleaseVersionRuntimeSlots { pub(crate) fn source_runtime_fd_bound()->usize{MAC_RUNTIME_FDS} }
slots!(IOSArchiveRuntimeSlots, IOSArchiveInstalledRuntime, runtime::IOSArchiveInstalledProfile);
slots!(LocalHistoryRuntimeSlots, LocalHistoryInstalledRuntime, runtime::LocalReleaseHistoryInstalledProfile);
slots!(ToolAcquisitionRuntimeSlots, ToolAcquisitionInstalledRuntime, runtime::ToolAcquisitionInstalledProfile);
slots!(UploadKeyRuntimeSlots, UploadKeyInstalledRuntime, runtime::UploadKeyInstalledProfile);
#[path="android_upload_key_runtime_macos.rs"]
mod upload_key_runtime;
slots!(ArtifactInspectionRuntimeSlots, ArtifactInspectionInstalledRuntime, runtime::ArtifactInspectionInstalledProfile);

impl ToolAcquisitionRuntimeSlots {
    pub(crate) fn arm_public_ca_once(&mut self)->Result<()> {
        if !self.never_started(){return Err(AdmissionFailure::AlreadyUsed);}
        let book=self.inspection.as_mut().ok_or(AdmissionFailure::Unknown)?;
        if book.tool_ca_required||book.tool_ca.is_some(){return Err(AdmissionFailure::AlreadyUsed);}
        book.tool_ca_required=true;Ok(())
    }
    pub(crate) fn public_ca(&mut self,end:Instant,stop:&watch::Receiver<bool>)->Result<Vec<u8>> {
        if self.settlement{return Err(AdmissionFailure::AlreadyUsed);}
        let book=match(&mut self.inspection,&mut self.acquisition){(Some(b),None)=>b,(None,Some(c))=>&mut c.original,_=>return Err(AdmissionFailure::Unknown)};
        if !book.inspected||!book.tool_ca_required{return Err(AdmissionFailure::Inventory);}
        let (index,size,sha)=book.tool_ca.as_ref().ok_or(AdmissionFailure::Inventory)?.clone();
        if size==0||size>512*1024{return Err(AdmissionFailure::Bounds);}
        book.check_name(index,end,stop)?;
        let(actual,bytes)=book.read(index,size,true,end,stop)?;
        if actual!=sha{return Err(AdmissionFailure::Inventory);}
        book.check_name(index,end,stop)?;Ok(bytes)
    }
}
impl ToolAcquisitionInstalledRuntime {
    pub(crate) fn check_before_or_after_use(&self,end:Instant,stop:&watch::Receiver<bool>)->Result<()> {
        self.original.point(end,stop)?;
        if !self.claimed||self.no_effect||!self.original.inspected||!self.original.prepared
            ||self.original.retained_original_count().is_none_or(|n|n==0){return Err(AdmissionFailure::AlreadyUsed);}
        let result=(||{for(index,record)in self.original.records.iter().enumerate(){
            if record.state==State::Owned{self.original.check_name(index,end,stop)?;}
        }self.original.point(end,stop)})();
        if let Err(failure)=result{self.original.note_acl(failure,Instant::now());}result
    }
    pub(crate) fn check_before_settlement(&self,expired:&mut dyn FnMut(Option<(AdmissionFailure,Instant)>)->bool)->Result<()> {
        if !self.claimed||self.no_effect||!self.original.inspected||!self.original.prepared
            ||self.original.retained_original_count().is_none_or(|n|n==0){return Err(AdmissionFailure::AlreadyUsed);}
        for(index,record)in self.original.records.iter().enumerate(){
            if expired(self.original.first_failure()){return Err(AdmissionFailure::Deadline);}
            if record.state==State::Owned{self.original.check_name_with(index,&mut||if expired(self.original.first_failure()){
                Err(AdmissionFailure::Deadline)}else{Ok(())})?;}
        }
        Ok(())
    }
}

impl LocalHistoryInstalledRuntime {
    // These are audits of this domain's SAME original Book, not a new loan or
    // launch authority. Only the generated prepare/claim lifecycle admits use.
    fn check_local_with(&self, point: &mut dyn FnMut()->Result<()>) -> Result<()> {
        let result = (|| {
            point()?;
            if !self.claimed || self.no_effect || !self.original.inspected || !self.original.prepared {
                return Err(AdmissionFailure::AlreadyUsed);
            }
            // Includes admission/ACL custody and exact live/closed FD states.
            if self.original.retained_original_count().is_none_or(|count| count == 0) {
                return Err(AdmissionFailure::Unknown);
            }
            for (index, record) in self.original.records.iter().enumerate() {
                if record.state == State::Owned { self.original.check_name_with(index, point)?; }
            }
            point()
        })();
        if let Err(failure) = result { self.original.note_acl(failure, Instant::now()); }
        result
    }
    pub(crate) fn check_before_or_after_use(&self, end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        self.check_local_with(&mut || self.original.point(end, stop))
    }
    // Session.history_started retains/releases exactly one original settlement
    // task after child/IO joins. Work STOP is expected here; use its existing
    // first-failure-shortened cleanup endpoint, never a renewed work deadline.
    pub(crate) fn check_before_settlement(&self,
        expired: &mut dyn FnMut(Option<(AdmissionFailure, Instant)>)->bool) -> Result<()> {
        self.check_local_with(&mut || if expired(self.original.first_failure()) {
            Err(AdmissionFailure::Deadline)
        } else { Ok(()) })
    }
}

#[cfg(test)]
#[test]
fn local_history_runtime_audit_requires_original_claim_and_cleanup_clock() {
    fn empty() -> LocalHistoryInstalledRuntime {
        LocalHistoryInstalledRuntime { original: Book::new(), selection: VerifiedRuntime {
            python: PathBuf::from("/unused/python"), bootstrap: PathBuf::from("/unused/bootstrap"),
            core: PathBuf::from("/unused/core"), cwd: PathBuf::from("/unused"),
        }, claimed: false, no_effect: false }
    }
    let mut capability = empty();
    let (_sender, stop) = watch::channel(true);
    assert_eq!(capability.check_before_or_after_use(Instant::now()+std::time::Duration::from_secs(10), &stop),
        Err(AdmissionFailure::Stopped));
    let original = capability.original.first_failure();
    assert!(original.is_some_and(|(failure, _)| failure == AdmissionFailure::Stopped));
    let mut calls = 0;
    // Callback is reached despite work STOP, but no fake original claim is admitted.
    assert_eq!(capability.check_before_settlement(&mut |first| { assert_eq!(first, original); calls+=1; false }),
        Err(AdmissionFailure::AlreadyUsed));
    assert_eq!(calls, 1);
    assert_eq!(capability.original.first_failure(), original);
    assert_eq!(capability.check_before_settlement(&mut |_| true), Err(AdmissionFailure::Deadline));
    assert_eq!(capability.original.first_failure(), original);
    assert_eq!(capability.original.settle(&mut |_| false), CloseOutcome::Settled);
    assert!(capability.original.settled()); // Rejected audit did not suppress actual consume.

    let mut capability = empty();
    capability.claimed = true;
    capability.original.inspected = true;
    capability.original.prepared = true;
    assert_eq!(capability.check_before_settlement(&mut |_| false), Err(AdmissionFailure::Unknown));
    assert!(capability.original.first_failure().is_some_and(|(failure, _)| failure == AdmissionFailure::Unknown));
    let mut capability = empty();
    capability.claimed = true;
    capability.no_effect = true;
    assert_eq!(capability.check_before_settlement(&mut |_| false), Err(AdmissionFailure::AlreadyUsed));
    let mut slots = LocalHistoryRuntimeSlots::new();
    assert!(slots.capability().is_err() && slots.transfer_once().is_err());
    assert_eq!(slots.settle_originals(&mut |_| false), CloseOutcome::Settled);
    assert!(slots.settled() && slots.capability().is_err());
}


// Inert checks over the same COMMON Book used by both new action slots.
// No SnapshotBook/native handle is created; entered/missing are negative DATA.
#[cfg(test)]
pub(crate) fn installed_github_actions_slots_data_check() -> bool {
    use std::any::TypeId;
    let types = [TypeId::of::<PassiveRuntimeSlots>(), TypeId::of::<GitHubReadOnlyRuntimeSlots>(),
        TypeId::of::<GitHubPreflightRuntimeSlots>(), TypeId::of::<GitHubReleaseRuntimeSlots>(),
        TypeId::of::<GitHubSetupRuntimeSlots>()];
    for (index, original) in types.iter().enumerate() { if types[index + 1..].contains(original) { return false; } }
    macro_rules! inert_action {
        ($slot:ty) => {{
            let mut empty = <$slot>::new();
            if !empty.never_started() || !empty.no_child_effect() || empty.settled()
                || empty.first_failure().is_some() || empty.capability().is_ok() || empty.transfer_once().is_ok()
                || empty.retained_bytes() != Some(std::mem::size_of::<$slot>()) { return false; }
            if empty.settle_originals(&mut |_| false) != CloseOutcome::Settled || !empty.settled()
                || empty.never_started() || empty.capability().is_ok()
                || empty.settle_originals(&mut |_| false) != CloseOutcome::Unknown { return false; }
            let mut missing = <$slot>::new();
            missing.inspection = None;
            if missing.never_started() || missing.no_child_effect() || missing.capability().is_ok()
                || missing.first_failure().is_none() || missing.retained_bytes().is_some()
                || missing.settle_originals(&mut |_| false) != CloseOutcome::Unknown || missing.settled() { return false; }
            let mut entered = <$slot>::new();
            entered.inspection.as_mut().unwrap().acl_entered = true;
            if entered.never_started() || entered.retained_bytes().is_some() || entered.transfer_once().is_ok()
                || entered.settle_originals(&mut |_| false) != CloseOutcome::Unknown || entered.settled() { return false; }
            let mut interrupted = <$slot>::new();
            interrupted.mark_interrupted();
            if interrupted.never_started() || interrupted.retained_bytes().is_some()
                || interrupted.settle_originals(&mut |_| false) != CloseOutcome::Unknown || interrupted.settled() { return false; }
            let now = Instant::now();
            let early = now.checked_sub(std::time::Duration::from_millis(1)).unwrap_or(now);
            let failed = <$slot>::new();
            let original = failed.inspection.as_ref().unwrap();
            original.note_acl(AdmissionFailure::Ownership, early);
            original.note_acl(AdmissionFailure::Native, now);
            original.invalid_acl();
            if failed.first_failure() != Some((AdmissionFailure::Ownership, early))
                || failed.retained_bytes().is_some() { return false; }
        }};
    }
    inert_action!(GitHubPreflightRuntimeSlots);
    inert_action!(GitHubReleaseRuntimeSlots);
    inert_action!(GitHubSetupRuntimeSlots);
    macro_rules! actual_prepare_return {
        ($capability:ident) => {{
            let selection = || VerifiedRuntime { python: PathBuf::from("/inert/python"),
                bootstrap: PathBuf::from("/inert/bootstrap"), core: PathBuf::from("/inert/core"),
                cwd: PathBuf::from("/inert") };
            let (_sender, stop) = watch::channel(false);
            let mut original = $capability { original: Book::new(), selection: selection(), claimed: false, no_effect: false };
            let before = Instant::now();
            let end = before + std::time::Duration::from_secs(10);
            let mut events = Vec::new(); let mut reported = None; let mut callback_at = None;
            // Calls the REAL original prepare_once_observed. The uninspected
            // Book's first guard returns before real_user, a frame or any FD.
            let refused = matches!(original.prepare_once_observed(end, &stop, &mut |first| {
                events.push("publish"); reported = first; callback_at = Some(Instant::now());
            }), Err(AdmissionFailure::AlreadyUsed));
            events.push("return");
            let later_claim_refused = original.claim_once().is_err();
            events.push("later-claim");
            let Some((failure, detected_at)) = reported else { return false; };
            if !refused || !later_claim_refused || events != ["publish", "return", "later-claim"]
                || failure != AdmissionFailure::AlreadyUsed || detected_at < before
                || !callback_at.is_some_and(|at| detected_at <= at)
                || original.original.first_failure() != reported || original.original.acl_entered
                || original.original.acl.is_some() || !original.original.records.is_empty()
                || original.original.retained_heap_bytes() != Some(0) { return false; }
            let mut repeated = None;
            if !matches!(original.prepare_once_observed(end, &stop, &mut |first| repeated = first),
                    Err(AdmissionFailure::AlreadyUsed)) || repeated != reported { return false; }
            let early = before.checked_sub(std::time::Duration::from_millis(1)).unwrap_or(before);
            let mut prior = $capability { original: Book::new(), selection: selection(), claimed: false, no_effect: false };
            prior.original.note_acl(AdmissionFailure::Ownership, early);
            let mut prior_report = None;
            if !matches!(prior.prepare_once_observed(end, &stop, &mut |first| prior_report = first),
                    Err(AdmissionFailure::AlreadyUsed))
                || prior_report != Some((AdmissionFailure::Ownership, early))
                || prior.original.first_failure() != prior_report { return false; }
            let mut entered = $capability { original: Book::new(), selection: selection(), claimed: false, no_effect: false };
            entered.original.acl_entered = true;
            let mut entered_report = None;
            if !matches!(entered.prepare_once_observed(end, &stop, &mut |first| entered_report = first),
                    Err(AdmissionFailure::AlreadyUsed))
                || !matches!(entered_report, Some((AdmissionFailure::AlreadyUsed, _)))
                || !entered.original.acl_invalid.get() || entered.original.retained_heap_bytes().is_some()
                || entered.original.first_failure() != entered_report
                || entered.original.settle(&mut |_| false) != CloseOutcome::Unknown
                || entered.original.settled() { return false; }
        }};
    }
    actual_prepare_return!(GitHubPreflightInstalledRuntime);
    actual_prepare_return!(GitHubReleaseInstalledRuntime);
    actual_prepare_return!(GitHubSetupInstalledRuntime);
    true
}
#[cfg(test)]
#[test]
fn installed_github_action_original_slots_are_inert_and_uncertainty_is_absorbing() {
    assert!(installed_github_actions_slots_data_check());
}

// This existing installed-shell DATA route never constructs a SnapshotBook or
// touches a descriptor. It tests missing/empty custody, not native free evidence.
#[cfg(test)]
pub(crate) fn common_acl_data_check() -> bool {
    #[cfg(not(feature = "macos-android-registration-helper"))]
    {
        // Pure request DATA/shape checks: never open a path, snapshot or peer.
        if RemovalRequestOriginal::reserved([0;16]).is_some(){return false;}
        let untouched=RemovalRequestOriginal::reserved([3;16]).unwrap();
        if untouched.entered||untouched.ready.get()||untouched.indices.is_some()||untouched.request.is_some()
            ||RemovalRequestOriginal::working_reservation_bytes().is_none_or(|n|n>256*1024){return false;}
        drop(untouched);
        // The actual fixed parser: two entries only, duplicate/type/truncation
        // refusal and total64 infrastructure bound, including this request.
        let own="r-11111111111111111111111111111111";
        let mut pair=RemovalRequestNames::new(own,false);
        let mut raw=Vec::new();
        for (kind,name) in [(nix::libc::DT_REG,b"request.json".as_slice()),(nix::libc::DT_SOCK,b"s".as_slice())]{
            raw.extend_from_slice(&1u64.to_ne_bytes());raw.push(kind);raw.extend_from_slice(&(name.len() as u16).to_ne_bytes());raw.extend_from_slice(name);
        }
        if pair.block(&raw).is_err()||pair.complete().is_err()||pair.push(1,nix::libc::DT_REG,b"extra").is_ok(){return false;}
        let mut one=RemovalRequestNames::new(own,false);
        if one.push(1,nix::libc::DT_REG,b"request.json").is_err()||one.complete().is_ok()
            ||one.push(1,nix::libc::DT_REG,b"request.json").is_ok(){return false;}
        for (kind,name,inode) in [(nix::libc::DT_REG,b"s".as_slice(),1),(nix::libc::DT_LNK,b"request.json".as_slice(),1),
            (nix::libc::DT_SOCK,b"s".as_slice(),0),(nix::libc::DT_REG,b"../request.json".as_slice(),1)]{
            if RemovalRequestNames::new(own,false).push(inode,kind,name).is_ok(){return false;}
        }
        for cut in [1,10,raw.len()-1]{if RemovalRequestNames::new(own,false).block(&raw[..cut]).is_ok(){return false;}}
        let mut infra=RemovalRequestNames::new(own,true);
        if infra.complete().is_ok()||infra.push(1,nix::libc::DT_DIR,own.as_bytes()).is_err(){return false;}
        for i in 1..64{let name=format!("r-{i:032x}");if infra.push(1,nix::libc::DT_DIR,name.as_bytes()).is_err(){return false;}}
        if infra.complete().is_err()||infra.count!=64||infra.push(1,nix::libc::DT_DIR,b"r-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee").is_ok(){return false;}
        for name in [b"r-00000000000000000000000000000000".as_slice(),b"r-ABCDEF12345678901234567890123456".as_slice(),b"r-11".as_slice()]{
            if RemovalRequestNames::new(own,true).push(1,nix::libc::DT_DIR,name).is_ok(){return false;}
        }
    }
    #[cfg(not(feature = "macos-android-registration-helper"))]
    {
        let book=Book::new();let (_sender,stop)=watch::channel(false);let now=Instant::now();
        if book.removal_gate.is_some() || book.removal_clock_vetoed(){return false;}
        if book.removal_point_result(Err(AppRemovalCut::ParentClock))!=Err(AdmissionFailure::Unknown)
            || !book.removal_clock_vetoed() || book.first_failure().is_some(){return false;}
        // A new real point resets the marker; ordinaryNone remains unchanged.
        if book.point(now+std::time::Duration::from_secs(1),&stop).is_err() || book.removal_clock_vetoed(){return false;}
        if book.removal_point_result(Err(AppRemovalCut::Local(AdmissionFailure::Unknown)))!=Err(AdmissionFailure::Unknown)
            || book.removal_clock_vetoed(){return false;}
        book.note_acl(AdmissionFailure::Ownership,now);
        let _=book.removal_point_result(Err(AppRemovalCut::ParentClock));
        if book.first_failure()!=Some((AdmissionFailure::Ownership,now)) || !book.removal_clock_vetoed(){return false;}
        if book.point(now,&stop)!=Err(AdmissionFailure::Deadline) || book.removal_clock_vetoed(){return false;}
        let later=now+std::time::Duration::from_nanos(1);
        if !book.remember_acl_parent_veto(Some((SnapshotFailure::Stopped,now)))
            || book.source_acl_first(Some((SnapshotFailure::Stopped,now))).is_some()
            || book.source_acl_first(Some((SnapshotFailure::Native,now)))!=Some((AdmissionFailure::Native,now))
            || book.source_acl_first(Some((SnapshotFailure::Stopped,later)))!=Some((AdmissionFailure::Stopped,later))
            || book.first_failure()!=Some((AdmissionFailure::Ownership,now)){return false;}
        let malformed=Book::new();
        if malformed.remember_acl_parent_veto(Some((SnapshotFailure::Native,now))) || !malformed.acl_invalid.get(){return false;}
        // The maintenance registration gate uses the SAME Book marker even
        // without a retained-removal inspector. No native original is created.
        use crate::saved_command_owner::AndroidRegistrationSourceWorkFailure as F;
        let registered=Book::new();
        if registered.registration_point_result(Err(F::ParentClock))!=Err(AdmissionFailure::Unknown)
            || !registered.removal_clock_vetoed() || registered.first_failure().is_some(){return false;}
        if registered.point(now+std::time::Duration::from_secs(1),&stop).is_err()
            || registered.removal_clock_vetoed(){return false;}
        if registered.registration_point_result(Err(F::Local(AdmissionFailure::Native)))!=Err(AdmissionFailure::Native)
            || registered.removal_clock_vetoed(){return false;}
        registered.note_acl(AdmissionFailure::Native,now);
        let _=registered.registration_point_result(Err(F::ParentClock));
        if registered.first_failure()!=Some((AdmissionFailure::Native,now)){return false;}
        use AppRemovalCleanup as C;
        for (left,right,expected) in [(C::Allowed,C::Allowed,C::Allowed),
            (C::ParentClock,C::Allowed,C::ParentClock),(C::Allowed,C::ParentClock,C::ParentClock),
            (C::ParentClock,C::ParentClock,C::ParentClock),(C::LocalExpired,C::ParentClock,C::LocalExpired),
            (C::ParentClock,C::LocalExpired,C::LocalExpired),(C::LocalExpired,C::Allowed,C::LocalExpired)]{
            if Book::merge_cleanup_data(left,right)!=expected{return false;}
        }
        // Known work-stop has no local first-F: the real cleanup reducer may
        // use H, but a failed raw/hard cut and every real local failure remain
        // independent. Equality is never an admitted cleanup instant.
        let hard=now+std::time::Duration::from_secs(20);let local=Some((AdmissionFailure::Native,now));
        if AppRemovalWorkGate::cleanup_data(true,false,None,now+std::time::Duration::from_secs(11),hard)!=C::Allowed
            || AppRemovalWorkGate::cleanup_data(false,false,None,now,hard)!=C::ParentClock
            || AppRemovalWorkGate::cleanup_data(true,false,None,hard,hard)!=C::ParentClock
            || AppRemovalWorkGate::cleanup_data(true,false,local,now+std::time::Duration::from_secs(10),hard)!=C::LocalExpired
            || AppRemovalWorkGate::cleanup_data(true,false,local,now+std::time::Duration::from_secs(9),hard)!=C::Allowed
            || AppRemovalWorkGate::cleanup_data(true,true,None,now,hard)!=C::LocalExpired
            || AppRemovalWorkGate::cleanup_data(false,true,local,now,hard)!=C::LocalExpired{return false;}
        // A fresh final cleanup sample cannot recycle the preceding work veto.
        if registered.cleanup_verdict(None)!=C::Allowed || registered.removal_clock_vetoed()
            || registered.first_failure()!=Some((AdmissionFailure::Native,now)){return false;}

    }

    macro_rules! empty_slots {
        ($($slot:ty),+ $(,)?) => { $({
            let mut slots = <$slot>::new();
            if !slots.never_started() || slots.retained_bytes() != Some(std::mem::size_of::<$slot>()) { return false; }
            if slots.settle_originals(&mut |_| false) != CloseOutcome::Settled || !slots.settled()
                || slots.never_started() || slots.settle_originals(&mut |_| false) != CloseOutcome::Unknown { return false; }
        })+ };
    }
    empty_slots!(PassiveRuntimeSlots, ConfigurationRuntimeSlots, IOSArchiveRuntimeSlots);
    let mut missing = Book::new();
    missing.acl_entered = true; // An entered-but-unreturned original is not empty.
    missing.records.push(Record { state: State::Closed, fd: None, parent: None, name: String::new(),
        identity: None, android_flags: None });
    if missing.never_started() || missing.admission_custody_ready() || missing.retained_heap_bytes().is_some()
        || missing.common_settled() || missing.settle(&mut |_| false) != CloseOutcome::Unknown || missing.settled() {
        return false;
    }
    let now = Instant::now();
    let early = now.checked_sub(std::time::Duration::from_millis(1)).unwrap_or(now);
    let failed = Book::new();
    failed.note_acl(AdmissionFailure::Ownership, early);
    failed.note_acl(AdmissionFailure::Native, now);
    failed.invalid_acl(); // Unknown cannot be cleared by a prior known refusal.
    if failed.first_failure() != Some((AdmissionFailure::Ownership, early)) || !failed.acl_invalid.get()
        || failed.retained_heap_bytes().is_some() || failed.common_settled() { return false; }
    let original = Identity { dev: 7, ino: 11, mode: 0o100444, uid: 0, gid: 0, links: 1, size: 0,
        mtime: 1, mtime_ns: 2, ctime: 3, ctime_ns: 4, flags: 0x1234 };
    let Ok(expected) = original.acl_expected() else { return false; };
    if (expected.device, expected.inode, expected.mode, expected.owner, expected.group, expected.flags)
        != (7, 11, 0o100444, 0, 0, 0x1234) { return false; }
    let mut negative = original; negative.dev = -1;
    negative.acl_expected().is_err()
}
slots!(OfflinePreflightRuntimeSlots, OfflinePreflightInstalledRuntime, runtime::OfflinePreflightInstalledProfile);
slots!(EnvironmentDiagnosticsRuntimeSlots, EnvironmentDiagnosticsInstalledRuntime, runtime::EnvironmentDiagnosticsInstalledProfile);
slots!(ProjectRecoveryRuntimeSlots, ProjectRecoveryInstalledRuntime, runtime::ProjectRecoveryInstalledProfile);

#[cfg(test)]
pub(crate) fn installed_doctor_recovery_slots_data_check() -> bool {
    // The actual COMMON Book is shared, not repaired or replaced here. Only
    // empty/missing/entered DATA: no SnapshotBook allocation or native return.
    use std::any::TypeId;
    if TypeId::of::<EnvironmentDiagnosticsRuntimeSlots>() == TypeId::of::<ProjectRecoveryRuntimeSlots>()
        || TypeId::of::<ProjectRecoveryRuntimeSlots>() == TypeId::of::<OfflinePreflightRuntimeSlots>()
        || TypeId::of::<EnvironmentDiagnosticsRuntimeSlots>() == TypeId::of::<AndroidBuildRuntimeSlots>() { return false; }
    macro_rules! inert_original {
        ($slot:ty) => {{
            let mut empty = <$slot>::new();
            if !empty.never_started() || !empty.no_child_effect() || empty.settled()
                || empty.first_failure().is_some() || empty.capability().is_ok() || empty.transfer_once().is_ok()
                || empty.retained_bytes() != Some(std::mem::size_of::<$slot>()) { return false; }
            if empty.settle_originals(&mut |_| false) != CloseOutcome::Settled || !empty.settled()
                || empty.never_started() || empty.capability().is_ok()
                || empty.settle_originals(&mut |_| false) != CloseOutcome::Unknown { return false; }
            let mut missing = <$slot>::new();
            missing.inspection = None;
            if missing.never_started() || missing.no_child_effect() || missing.capability().is_ok()
                || missing.first_failure().is_none() || missing.retained_bytes().is_some()
                || missing.settle_originals(&mut |_| false) != CloseOutcome::Unknown || missing.settled() { return false; }
            let mut entered = <$slot>::new();
            entered.inspection.as_mut().unwrap().acl_entered = true;
            if entered.never_started() || entered.retained_bytes().is_some() || entered.transfer_once().is_ok()
                || entered.settle_originals(&mut |_| false) != CloseOutcome::Unknown || entered.settled() { return false; }
            let mut interrupted = <$slot>::new();
            interrupted.mark_interrupted();
            if interrupted.never_started() || interrupted.retained_bytes().is_some()
                || interrupted.settle_originals(&mut |_| false) != CloseOutcome::Unknown || interrupted.settled() { return false; }
        }};
    }
    inert_original!(EnvironmentDiagnosticsRuntimeSlots);
    inert_original!(ProjectRecoveryRuntimeSlots);
    true
}
#[cfg(test)]
#[test]
fn installed_doctor_recovery_original_slots_are_inert_and_uncertainty_is_absorbing() {
    assert!(installed_doctor_recovery_slots_data_check());
}

#[cfg(test)]
pub(crate) fn installed_offline_slots_data_check() -> bool {
    // Empty memory-only slots: never call inspect, prepare, claim or settlement.
    // This is not native cleanup evidence; the shared Book's ACL finality is separate.
    let mut slots = OfflinePreflightRuntimeSlots::new();
    if !slots.never_started() || slots.settled() || slots.capability().is_ok()
        || slots.transfer_once().is_ok() { return false; }
    slots.mark_interrupted();
    !slots.never_started() && !slots.settled() && slots.capability().is_err()
        && slots.transfer_once().is_err()
}
#[cfg(test)]
#[test]
fn installed_offline_slots_refuse_without_original_inspection() {
    assert!(installed_offline_slots_data_check());
}

// The iOS owner lends its original, first-failure-shortened cleanup endpoint.
// STOP is expected during final settlement, not permission to renew a clock.
fn ios_audit_point(end: Instant, original: &watch::Receiver<Instant>) -> Result<()> {
    if original.has_changed().is_err() || Instant::now() >= end.min(*original.borrow()) {
        return Err(AdmissionFailure::Deadline);
    }
    Ok(())
}
impl Book {
    fn ios_check_after_use(&self, end: Instant, original: &watch::Receiver<Instant>) -> Result<()> {
        if !self.inspected || !self.admission_custody_ready() { return Err(AdmissionFailure::Unknown); }
        for (index, record) in self.records.iter().enumerate() {
            ios_audit_point(end, original)?;
            if record.state != State::Owned { continue; }
            let expected = record.identity.ok_or(AdmissionFailure::Identity)?;
            let actual = stat::fstat(self.fd(index)?).map_err(native_error)?;
            ios_audit_point(end, original)?;
            let named = if let Some(parent) = record.parent {
                stat::fstatat(self.fd(parent)?, record.name.as_str(), AtFlags::AT_SYMLINK_NOFOLLOW)
            } else { stat::lstat(Path::new("/")) }.map_err(native_error)?;
            if Identity::of(&actual) != expected || Identity::of(&named) != expected { return Err(AdmissionFailure::Identity); }
            ios_audit_point(end, original)?;
            self.filesystem(index, expected, &mut || ios_audit_point(end, original).is_err())?;
            ios_audit_point(end, original)?;
        }
        Ok(())
    }
}
impl IOSArchiveRuntimeSlots {
    pub(crate) fn ios_check_after_use(&self, end: Instant, original: &watch::Receiver<Instant>) -> Result<()> {
        if self.settlement { return Err(AdmissionFailure::AlreadyUsed); }
        match (&self.inspection, &self.acquisition) {
            (None, Some(capability)) if capability.claimed => capability.original.ios_check_after_use(end, original),
            _ => Err(AdmissionFailure::AlreadyUsed),
        }
    }
}

// Absence is observed only under an actually retained protected parent, and is
// rechecked under both W and the original cleanup endpoint. Any present malformed
// or pending namespace refuses; it never selects the writable legacy fallback.
#[derive(Clone, Copy)]
enum IOSManagedSelection {
    AbsentNamespace { library: usize },
    AbsentFinal { namespace: usize },
    Present { namespace: usize },
}
// Only the already-held original directory is queried. ENOENT alone admits
// absence; a symlink, non-directory parent, permission or I/O failure never does.
fn ios_named_absent(parent: &OwnedFd, name: &str, point: &mut dyn FnMut()->Result<()>) -> Result<bool> {
    point()?;
    let observed = stat::fstatat(parent, name, AtFlags::AT_SYMLINK_NOFOLLOW);
    point()?;
    match observed {
        Ok(_) => Ok(false),
        Err(error) if error == nix::errno::Errno::ENOENT => Ok(true),
        Err(_) => Err(AdmissionFailure::Native),
    }
}
struct IOSXcodeAlias { parent: usize, identity: Identity, target: PathBuf }
/// Distinct tool originals, reusing only Book's finite no-follow descriptor,
/// metadata and one-attempt close primitives. No runtime/tool interchange.
pub(crate) struct IOSXcodeSlots {
    original: Book, managed: Option<IOSManagedSelection>, alias: Option<IOSXcodeAlias>, sdk_alias: Option<IOSXcodeAlias>, developer: Option<usize>, executable: Option<usize>,
    sdk: Option<usize>, developer_path: Option<PathBuf>, sdk_path: Option<PathBuf>,
    signing: Option<[usize; 3]>, recovery_security: Option<usize>, signing_check_openssl: Option<usize>, validation_only: bool, upload: Option<(usize,usize)>,
    audit: watch::Receiver<Instant>, prepared: bool,
}
impl IOSXcodeSlots {
    pub(crate) fn new(audit: watch::Receiver<Instant>) -> Self {
        Self { original: Book::new(), managed: None, alias: None, sdk_alias: None, developer: None, executable: None, sdk: None,
            developer_path: None, sdk_path: None, signing: None, recovery_security: None, signing_check_openssl: None,
            validation_only: false, upload: None, audit, prepared: false }
    }
    pub(crate) fn arm_acl_once(&mut self, end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        self.original.arm_acl_once(end, stop)
    }
    pub(crate) fn first_failure(&self) -> Option<(AdmissionFailure, Instant)> { self.original.first_failure() }
    pub(crate) fn retained_original_count(&self)->Option<usize>{self.original.retained_original_count()}
    pub(crate) fn retained_bytes(&self) -> Option<usize> {
        let mut bytes = std::mem::size_of::<Self>().checked_add(self.original.retained_heap_bytes()?)?;
        if let Some(alias) = &self.alias { bytes = bytes.checked_add(alias.target.capacity())?; }
        if let Some(alias) = &self.sdk_alias { bytes = bytes.checked_add(alias.target.capacity())?; }
        if let Some(path) = &self.developer_path { bytes = bytes.checked_add(path.capacity())?; }
        if let Some(path) = &self.sdk_path { bytes = bytes.checked_add(path.capacity())?; }
        Some(bytes)
    }
    pub(crate) fn inspect_once(&mut self, end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        self.inspect_selected(end, stop, false)
    }
    pub(crate) fn inspect_signed_once(&mut self, end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        self.inspect_selected(end, stop, true)
    }
    /// Check-only assigned P12/profile validation has one fixed executable.
    /// Keep this receipt separate from full Xcode, IPA validation and recovery;
    /// only the original armed Book can inspect or settle these four records.
    pub(crate) fn inspect_signing_check_once(&mut self, end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        if !self.original.inspection_ready() { return Err(AdmissionFailure::AlreadyUsed); }
        self.original.records.try_reserve_exact(4).map_err(native_error)?;
        self.original.started = true;
        checkpoint(end, stop)?;
        native::real_user().map_err(native_error)?;
        let bin = self.original.chain(Path::new("/usr/bin"), end, stop)?;
        self.signing_check_openssl = Some(self.original.open(Some(bin), "openssl", false, end, stop)?);
        self.original.inspected = true;
        let _ = self.signing_check_binding_data()?;
        self.check_current(end, stop)
    }
    /// Current IPA validation needs only the three fixed system tools, not an
    /// Xcode selection, signing account, build permission or upload executable.
    /// The same original inspector must have armed this Book before entry.
    pub(crate) fn inspect_validation_once(&mut self, end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        if !self.original.inspection_ready() { return Err(AdmissionFailure::AlreadyUsed); }
        self.original.records.try_reserve_exact(6).map_err(native_error)?;
        self.original.started = true;
        self.validation_only = true;
        checkpoint(end, stop)?;
        native::real_user().map_err(native_error)?;
        let bin = self.original.chain(Path::new("/usr/bin"), end, stop)?;
        let security = self.original.open(Some(bin), "security", false, end, stop)?;
        let codesign = self.original.open(Some(bin), "codesign", false, end, stop)?;
        let openssl = self.original.open(Some(bin), "openssl", false, end, stop)?;
        self.signing = Some([security, codesign, openssl]);
        self.original.inspected = true;
        let _ = self.validation_binding_data()?;
        self.check_current(end, stop)
    }
    pub(crate) fn inspect_recovery_once(&mut self, end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        if !self.original.inspection_ready() { return Err(AdmissionFailure::AlreadyUsed); }
        self.original.records.try_reserve_exact(8).map_err(native_error)?;
        self.original.started = true;
        checkpoint(end, stop)?;
        native::real_user().map_err(native_error)?;
        // Recovery has no Xcode/config/material prerequisite. Retain only its
        // one fixed Security original in the same audited tool book.
        let bin = self.original.chain(Path::new("/usr/bin"), end, stop)?;
        self.recovery_security = Some(self.original.open(Some(bin), "security", false, end, stop)?);
        self.original.inspected = true;
        let _ = self.recovery_binding_data()?;
        self.check_current(end, stop)
    }
    fn named_absent(&self, parent: usize, name: &str, point: &mut dyn FnMut()->Result<()>) -> Result<bool> {
        point()?;
        ios_named_absent(self.original.fd(parent)?, name, point)
    }
    fn check_managed(&self, point: &mut dyn FnMut()->Result<()>) -> Result<()> {
        use crate::ios_toolchain::{MANAGED_NAMESPACE, MANAGED_PENDING, MANAGED_ATTEMPT, STANDARD_APP};
        let Some(selection) = self.managed else { return Ok(()); }; // System-only validation/recovery.
        match selection {
            IOSManagedSelection::AbsentNamespace { library } => {
                if !self.named_absent(library, MANAGED_NAMESPACE, point)? { return Err(AdmissionFailure::Identity); }
            }
            IOSManagedSelection::AbsentFinal { namespace } | IOSManagedSelection::Present { namespace } => {
                if !self.named_absent(namespace, MANAGED_PENDING, point)?
                    || !self.named_absent(namespace, MANAGED_ATTEMPT, point)? { return Err(AdmissionFailure::Inventory); }
                let absent = self.named_absent(namespace, STANDARD_APP, point)?;
                if absent != matches!(selection, IOSManagedSelection::AbsentFinal { .. }) { return Err(AdmissionFailure::Identity); }
            }
        }
        point()
    }
    fn inspect_managed_developer(&mut self, end:Instant, stop:&watch::Receiver<bool>) -> Result<Option<usize>> {
        use crate::ios_toolchain::{MANAGED_PARENT, MANAGED_NAMESPACE, MANAGED_PENDING, MANAGED_ATTEMPT, MANAGED_DEVELOPER, STANDARD_APP};
        let library = self.original.chain(Path::new(MANAGED_PARENT), end, stop)?;
        if self.named_absent(library, MANAGED_NAMESPACE, &mut || checkpoint(end, stop))? {
            self.managed = Some(IOSManagedSelection::AbsentNamespace { library });
            self.check_managed(&mut || checkpoint(end, stop))?;
            return Ok(None);
        }
        // Present but inaccessible, symlinked, writable, wrong-owner, ACL or
        // malformed directories refuse through the SAME original Book, no catch
        // that changes them into absence and no second inspector/copy owner.
        let namespace = self.original.open(Some(library), MANAGED_NAMESPACE, true, end, stop)?;
        if !self.named_absent(namespace, MANAGED_PENDING, &mut || checkpoint(end, stop))?
            || !self.named_absent(namespace, MANAGED_ATTEMPT, &mut || checkpoint(end, stop))? {
            return Err(AdmissionFailure::Inventory);
        }
        if self.named_absent(namespace, STANDARD_APP, &mut || checkpoint(end, stop))? {
            self.managed = Some(IOSManagedSelection::AbsentFinal { namespace });
            self.check_managed(&mut || checkpoint(end, stop))?;
            return Ok(None);
        }
        self.managed = Some(IOSManagedSelection::Present { namespace });
        let app = self.original.open(Some(namespace), STANDARD_APP, true, end, stop)?;
        let contents = self.original.open(Some(app), "Contents", true, end, stop)?;
        self.developer = Some(self.original.open(Some(contents), "Developer", true, end, stop)?);
        self.developer_path = Some(PathBuf::from(MANAGED_DEVELOPER));
        self.check_managed(&mut || checkpoint(end, stop))?;
        Ok(Some(app))
    }
    fn inspect_developer(&mut self,end:Instant,stop:&watch::Receiver<bool>,account:u32)->Result<usize>{
        if let Some(app) = self.inspect_managed_developer(end, stop)? { return Ok(app); }
        use crate::ios_toolchain::{APPLICATIONS,STANDARD_APP,selection_alias_owner,sibling_target};
        let applications = self.original.chain(Path::new(APPLICATIONS), end, stop)?;
        checkpoint(end, stop)?;
        let named = stat::fstatat(self.original.fd(applications)?, STANDARD_APP, AtFlags::AT_SYMLINK_NOFOLLOW).map_err(native_error)?;
        let app = if named.st_mode & SFlag::S_IFMT.bits() == SFlag::S_IFLNK.bits() {
            if !selection_alias_owner(named.st_uid, account) || named.st_nlink != 1 || !(1..=1024).contains(&named.st_size) {
                return Err(AdmissionFailure::Ownership);
            }
            checkpoint(end, stop)?;
            let target = fcntl::readlinkat(self.original.fd(applications)?, STANDARD_APP).map_err(native_error)?;
            let target = PathBuf::from(target);
            let name = sibling_target(target.to_str().ok_or(AdmissionFailure::Bounds)?).ok_or(AdmissionFailure::Inventory)?.to_owned();
            self.alias = Some(IOSXcodeAlias { parent: applications, identity: Identity::of(&named), target });
            self.check_alias(end, stop)?;
            name
        } else { STANDARD_APP.to_owned() };
        // open() refuses a second alias and every symlink below this sibling.
        let app_index=self.original.open(Some(applications),&app,true,end,stop)?;
        let contents=self.original.open(Some(app_index),"Contents",true,end,stop)?;
        let parent=self.original.open(Some(contents),"Developer",true,end,stop)?;
        self.developer = Some(parent);
        self.developer_path = Some(Path::new(APPLICATIONS).join(&app).join("Contents/Developer"));
        Ok(app_index)
    }
    /// Same Store Session's selected upload tools, not an archive/build grant.
    pub(crate) fn inspect_upload_once(&mut self,end:Instant,stop:&watch::Receiver<bool>)->Result<()> {
        if !self.original.inspection_ready(){return Err(AdmissionFailure::AlreadyUsed);}
        self.original.records.try_reserve_exact(16).map_err(native_error)?;
        self.original.started=true;checkpoint(end,stop)?;
        let account=native::real_user().map_err(native_error)?;
        let bin=self.original.chain(Path::new("/usr/bin"),end,stop)?;
        let security=self.original.open(Some(bin),"security",false,end,stop)?;
        let codesign=self.original.open(Some(bin),"codesign",false,end,stop)?;
        let openssl=self.original.open(Some(bin),"openssl",false,end,stop)?;
        self.signing=Some([security,codesign,openssl]);
        let xcrun=self.original.open(Some(bin),"xcrun",false,end,stop)?;
        let app=self.inspect_developer(end,stop,account)?;
        self.upload=Some((app,xcrun));self.original.inspected=true;
        let _=self.upload_binding_data()?;self.check_current(end,stop)
    }
    fn inspect_selected(&mut self, end: Instant, stop: &watch::Receiver<bool>, signed: bool) -> Result<()> {
        use crate::ios_toolchain::{SDK_COMPONENTS,sdk_sibling_target};
        if !self.original.inspection_ready() { return Err(AdmissionFailure::AlreadyUsed); }
        self.original.records.try_reserve_exact(32).map_err(native_error)?;
        self.original.started = true;checkpoint(end,stop)?;
        let account=native::real_user().map_err(native_error)?;
        self.inspect_developer(end,stop,account)?;
        let parent=self.developer.ok_or(AdmissionFailure::Unknown)?;
        let mut tool = parent;
        for name in ["usr", "bin"] { tool = self.original.open(Some(tool), name, true, end, stop)?; }
        self.executable = Some(self.original.open(Some(tool), "xcodebuild", false, end, stop)?);
        let mut sdk = parent;
        let mut path = self.developer_path.clone().ok_or(AdmissionFailure::Unknown)?;
        for &name in &SDK_COMPONENTS[..4] {
            sdk = self.original.open(Some(sdk), name, true, end, stop)?;
            path.push(name);
        }
        checkpoint(end, stop)?;
        let named = stat::fstatat(self.original.fd(sdk)?, SDK_COMPONENTS[4], AtFlags::AT_SYMLINK_NOFOLLOW).map_err(native_error)?;
        let name = if named.st_mode & SFlag::S_IFMT.bits() == SFlag::S_IFLNK.bits() {
            if named.st_uid != 0 || named.st_nlink != 1 || !(1..=1024).contains(&named.st_size) {
                return Err(AdmissionFailure::Ownership);
            }
            checkpoint(end, stop)?;
            let target = PathBuf::from(fcntl::readlinkat(self.original.fd(sdk)?, SDK_COMPONENTS[4]).map_err(native_error)?);
            let name = sdk_sibling_target(target.to_str().ok_or(AdmissionFailure::Bounds)?).ok_or(AdmissionFailure::Inventory)?.to_owned();
            self.sdk_alias = Some(IOSXcodeAlias { parent: sdk, identity: Identity::of(&named), target });
            self.check_alias(end, stop)?;
            name
        } else { SDK_COMPONENTS[4].to_owned() };
        // The selected sibling is still an ordinary no-follow/root-owned Book
        // directory. A second alias is never followed or granted authority.
        sdk = self.original.open(Some(sdk), &name, true, end, stop)?;
        path.push(&name);
        self.sdk = Some(sdk); self.sdk_path = Some(path);
        if signed {
            // These fixed account/validator tools belong to the same retained
            // book and its pre/post audits/consuming closes. No PATH search or
            // second tools owner is introduced for the signed extension.
            let bin = self.original.chain(Path::new("/usr/bin"), end, stop)?;
            let security = self.original.open(Some(bin), "security", false, end, stop)?;
            let codesign = self.original.open(Some(bin), "codesign", false, end, stop)?;
            let openssl = self.original.open(Some(bin), "openssl", false, end, stop)?;
            self.signing = Some([security, codesign, openssl]);
        }
        self.original.inspected = true;
        let _ = self.binding_data()?;
        if signed { let _ = self.signing_binding_data()?; }
        self.check_current(end, stop)?;
        Ok(())
    }
    fn check_alias(&self, end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        for (slot, name) in [(self.alias.as_ref(), crate::ios_toolchain::STANDARD_APP),
            (self.sdk_alias.as_ref(), crate::ios_toolchain::SDK_COMPONENTS[4])] {
            let Some(alias) = slot else { continue; };
            checkpoint(end, stop)?;
            let named = stat::fstatat(self.original.fd(alias.parent)?, name,
                AtFlags::AT_SYMLINK_NOFOLLOW).map_err(native_error)?;
            if Identity::of(&named) != alias.identity { return Err(AdmissionFailure::Identity); }
            checkpoint(end, stop)?;
            let target = fcntl::readlinkat(self.original.fd(alias.parent)?, name).map_err(native_error)?;
            if target.as_os_str().as_bytes() != alias.target.as_os_str().as_bytes() { return Err(AdmissionFailure::Identity); }
            checkpoint(end, stop)?;
            let post = stat::fstatat(self.original.fd(alias.parent)?, name,
                AtFlags::AT_SYMLINK_NOFOLLOW).map_err(native_error)?;
            if Identity::of(&post) != alias.identity { return Err(AdmissionFailure::Identity); }
        }
        checkpoint(end, stop)
    }
    pub(crate) fn check_before_spawn(&mut self, end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        if !self.original.inspected || !self.original.admission_custody_ready() || self.prepared { return Err(AdmissionFailure::AlreadyUsed); }
        self.check_current(end, stop)?;
        self.prepared = true;
        Ok(())
    }
    fn check_current(&self, end: Instant, stop: &watch::Receiver<bool>) -> Result<()> {
        self.check_managed(&mut || checkpoint(end, stop))?;
        self.check_alias(end, stop)?;
        for index in 0..self.original.records.len() { self.original.check_name(index, end, stop)?; }
        checkpoint(end, stop)
    }
    pub(crate) fn binding_data(&self) -> Result<crate::ios_archive_protocol::ToolchainBinding> {
        use crate::ios_archive_protocol::{RootIdentity, ToolchainBinding};
        if self.validation_only || self.upload.is_some() || self.signing_check_openssl.is_some() { return Err(AdmissionFailure::Inventory); }
        if !self.original.inspected || !self.original.admission_custody_ready() { return Err(AdmissionFailure::Unknown); }
        let identity = |index: Option<usize>| -> Result<Identity> {
            self.original.records.get(index.ok_or(AdmissionFailure::Unknown)?).and_then(|r| r.identity).ok_or(AdmissionFailure::Identity)
        };
        let root = |id: Identity| RootIdentity { device: id.dev.to_string(), inode: id.ino.to_string(),
            mode: u32::from(id.mode), uid: id.uid, gid: id.gid };
        let developer = identity(self.developer)?; let sdk = identity(self.sdk)?;
        ToolchainBinding::new_data(crate::ios_archive_protocol::Profile::current().ok_or(AdmissionFailure::Inventory)?,self.developer_path.as_ref().ok_or(AdmissionFailure::Unknown)?, root(developer),
            self.tool_data(self.executable)?, self.sdk_path.as_ref().ok_or(AdmissionFailure::Unknown)?, root(sdk))
            .map_err(|_| AdmissionFailure::Inventory)
    }
    fn tool_data(&self, index: Option<usize>) -> Result<crate::ios_archive_protocol::ToolIdentity> {
        use crate::ios_archive_protocol::ToolIdentity;
        let tool = self.original.records.get(index.ok_or(AdmissionFailure::Unknown)?)
            .and_then(|record| record.identity).ok_or(AdmissionFailure::Identity)?;
        let nanos = |seconds: i64, remainder: i64| -> Result<String> {
            if !(0..1_000_000_000).contains(&remainder) { return Err(AdmissionFailure::Identity); }
            seconds.checked_mul(1_000_000_000).and_then(|s| s.checked_add(remainder)).filter(|n| *n >= 0)
                .map(|n| n.to_string()).ok_or(AdmissionFailure::Identity)
        };
        Ok(ToolIdentity { device: tool.dev.to_string(), inode: tool.ino.to_string(), mode: u32::from(tool.mode),
            uid: tool.uid, gid: tool.gid, links: u32::from(tool.links), size: u64::try_from(tool.size).map_err(native_error)?,
            mtime_ns: nanos(tool.mtime, tool.mtime_ns)?, ctime_ns: nanos(tool.ctime, tool.ctime_ns)? })
    }
    pub(crate) fn signing_binding_data(&self) -> Result<crate::ios_archive_protocol::SigningToolBindings> {
        if self.validation_only || self.upload.is_some() || self.signing_check_openssl.is_some() { return Err(AdmissionFailure::Inventory); }
        self.system_signing_data()
    }
    pub(crate) fn signing_check_binding_data(&self) -> Result<crate::ios_archive_protocol::ToolIdentity> {
        if self.validation_only || self.upload.is_some() || self.managed.is_some() || self.alias.is_some() || self.sdk_alias.is_some()
            || self.developer.is_some() || self.executable.is_some() || self.sdk.is_some()
            || self.developer_path.is_some() || self.sdk_path.is_some() || self.recovery_security.is_some() || self.signing.is_some()
            || self.signing_check_openssl != Some(3) || self.original.records.len() != 4
            || self.original.retained_original_count() != Some(4)
            || !self.original.inspected || !self.original.admission_custody_ready() {
            return Err(AdmissionFailure::Inventory);
        }
        let tool = self.tool_data(self.signing_check_openssl)?;
        if !tool.valid() || tool.uid != 0 || tool.mode & 0o022 != 0 { return Err(AdmissionFailure::Inventory); }
        Ok(tool)
    }
    pub(crate) fn validation_binding_data(&self) -> Result<crate::ios_archive_protocol::SigningToolBindings> {
        if !self.validation_only || self.signing_check_openssl.is_some() || self.upload.is_some() || self.managed.is_some() || self.alias.is_some() || self.sdk_alias.is_some()
            || self.developer.is_some() || self.executable.is_some() || self.sdk.is_some()
            || self.developer_path.is_some() || self.sdk_path.is_some() || self.recovery_security.is_some()
            || self.signing != Some([3, 4, 5]) || self.original.records.len() != 6
            || self.original.retained_original_count() != Some(6) {
            return Err(AdmissionFailure::Inventory);
        }
        self.system_signing_data()
    }
    pub(crate) fn upload_binding_data(&self)->Result<crate::local_store_execute_protocol::NativeTools> {
        if self.validation_only||self.signing_check_openssl.is_some()||self.sdk_alias.is_some()||self.executable.is_some()||self.sdk.is_some()
            ||self.sdk_path.is_some()||self.recovery_security.is_some(){return Err(AdmissionFailure::Inventory);}
        let(app,xcrun)=self.upload.ok_or(AdmissionFailure::Inventory)?;
        let root=|index:usize|->Result<crate::ios_archive_protocol::RootIdentity>{
            let id=self.original.records.get(index).and_then(|r|r.identity).ok_or(AdmissionFailure::Identity)?;
            Ok(crate::ios_archive_protocol::RootIdentity{device:id.dev.to_string(),inode:id.ino.to_string(),mode:u32::from(id.mode),uid:id.uid,gid:id.gid})
        };
        let signing_tools=self.system_signing_data()?;
        let upload_selection=crate::local_store_execute_protocol::UploadSelection::new_data(
            self.developer_path.as_ref().ok_or(AdmissionFailure::Unknown)?,root(app)?,root(self.developer.ok_or(AdmissionFailure::Unknown)?)?,self.tool_data(Some(xcrun))?)
            .map_err(|_|AdmissionFailure::Inventory)?;
        Ok(crate::local_store_execute_protocol::NativeTools::Ios{signing_tools,upload_selection})
    }
    fn system_signing_data(&self) -> Result<crate::ios_archive_protocol::SigningToolBindings> {
        if !self.original.inspected || !self.original.admission_custody_ready() { return Err(AdmissionFailure::Unknown); }
        let [security, codesign, openssl] = self.signing.ok_or(AdmissionFailure::Inventory)?;
        crate::ios_archive_protocol::SigningToolBindings::new_data(self.tool_data(Some(security))?,
            self.tool_data(Some(codesign))?, self.tool_data(Some(openssl))?).map_err(|_| AdmissionFailure::Inventory)
    }
    pub(crate) fn recovery_binding_data(&self) -> Result<crate::ios_archive_protocol::ToolIdentity> {
        if self.validation_only || self.signing_check_openssl.is_some() || self.upload.is_some() || self.managed.is_some() || !self.original.inspected || !self.original.admission_custody_ready()
            || self.signing.is_some() || self.developer.is_some() || self.sdk.is_some() || self.executable.is_some() {
            return Err(AdmissionFailure::Inventory);
        }
        self.tool_data(self.recovery_security)
    }
    pub(crate) fn check_after_use(&self, end: Instant) -> Result<()> {
        self.check_managed(&mut || ios_audit_point(end, &self.audit))?;
        self.original.ios_check_after_use(end, &self.audit)?;
        for (slot, name) in [(self.alias.as_ref(), crate::ios_toolchain::STANDARD_APP),
            (self.sdk_alias.as_ref(), crate::ios_toolchain::SDK_COMPONENTS[4])] {
            let Some(alias) = slot else { continue; };
            ios_audit_point(end, &self.audit)?;
            let actual = stat::fstatat(self.original.fd(alias.parent)?, name,
                AtFlags::AT_SYMLINK_NOFOLLOW).map_err(native_error)?;
            if Identity::of(&actual) != alias.identity { return Err(AdmissionFailure::Identity); }
            ios_audit_point(end, &self.audit)?;
            let target = fcntl::readlinkat(self.original.fd(alias.parent)?, name).map_err(native_error)?;
            if target.as_os_str().as_bytes() != alias.target.as_os_str().as_bytes() { return Err(AdmissionFailure::Identity); }
            ios_audit_point(end, &self.audit)?;
            let post = stat::fstatat(self.original.fd(alias.parent)?, name,
                AtFlags::AT_SYMLINK_NOFOLLOW).map_err(native_error)?;
            if Identity::of(&post) != alias.identity { return Err(AdmissionFailure::Identity); }
            ios_audit_point(end, &self.audit)?;
        }
        Ok(())
    }
    pub(crate) fn mark_interrupted(&mut self) { self.original.unknown = true; }
    pub(crate) fn settle_originals(&mut self, expired: &mut dyn FnMut(Option<(AdmissionFailure, Instant)>) -> bool) -> CloseOutcome {
        self.original.settle(expired)
    }
    pub(crate) fn settled(&self) -> bool { self.original.settled() }
}

#[cfg(test)]
mod ios_validation_tools_data_tests {
    use super::*;

    // Actual private temporary originals for the absence syscall only, NOT an
    // ACL/Apple/managed-namespace admission and never a manufactured Book grant.
    #[test]
    fn ios_managed_absence_is_enoent_only_and_rechecked_on_the_original_directory() {
        use std::{fs, os::unix::fs::symlink};
        let root = std::env::temp_dir().join(format!("mrk-managed-absence-{}-{}",
            std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir(&root).unwrap();
        let mut descriptors: Vec<OwnedFd> = Vec::new();
        let observed=(||->std::result::Result<(),Box<dyn std::error::Error>>{
            descriptors.push(fs::File::open(&root)?.into());
            let expect=|got:Result<bool>,expected:Result<bool>| -> std::result::Result<(),std::io::Error> {
                if got==expected {Ok(())} else {Err(std::io::Error::other("absence verdict mismatch"))}
            };
            let directory=&descriptors[0];
            expect(ios_named_absent(directory, ".pending", &mut ||Ok(())),Ok(true))?;
            fs::write(root.join(".pending"), b"")?;
            expect(ios_named_absent(directory, ".pending", &mut ||Ok(())),Ok(false))?;
            fs::remove_file(root.join(".pending"))?;
            symlink("missing",root.join(".pending"))?;
            expect(ios_named_absent(directory, ".pending", &mut ||Ok(())),Ok(false))?;
            fs::remove_file(root.join(".pending"))?;
            expect(ios_named_absent(directory, ".pending", &mut ||Err(AdmissionFailure::Deadline)),Err(AdmissionFailure::Deadline))?;
            // The old directory FD remains a directory, but presence changes
            // are read again instead of adopting its earlier empty observation.
            fs::create_dir(root.join("Xcode.app"))?;
            expect(ios_named_absent(directory, "Xcode.app", &mut ||Ok(())),Ok(false))?;
            fs::write(root.join("file"), b"")?;
            descriptors.push(fs::File::open(root.join("file"))?.into());
            expect(ios_named_absent(&descriptors[1], "Xcode.app", &mut ||Ok(())),Err(AdmissionFailure::Native))?;
            Ok(())
        })();
        // Consume each original once, independently of earlier result. Errors
        // are asserted only AFTER attempts; no native permission normalization.
        let mut closed=true;
        for descriptor in descriptors.into_iter().rev(){closed &= unistd::close(descriptor).is_ok();}
        let cleanup=fs::remove_dir_all(&root);
        assert!(closed,"temporary original close unconfirmed");
        assert!(cleanup.is_ok(),"temporary namespace cleanup failed");
        assert!(observed.is_ok(),"temporary absence checks failed: {:?}",observed.err());
    }
    #[test]
    fn ios_managed_presence_never_mints_missing_original_or_renews_cleanup() {
        let end=Instant::now()+std::time::Duration::from_secs(10);
        let (_sender,audit)=watch::channel(end);
        let mut tools=IOSXcodeSlots::new(audit);
        assert!(tools.managed.is_none());
        for selection in [IOSManagedSelection::AbsentNamespace{library:0},
            IOSManagedSelection::AbsentFinal{namespace:0}, IOSManagedSelection::Present{namespace:0}] {
            tools.managed=Some(selection);
            let mut points=0;
            // Actual absence path refuses before fstatat because no original
            // descriptor exists. A shaped selection does not manufacture ENOENT.
            assert!(tools.check_managed(&mut ||{points+=1;Ok(())}).is_err());
            assert_eq!(points,1);
            assert_eq!(tools.check_managed(&mut ||Err(AdmissionFailure::Deadline)),Err(AdmissionFailure::Deadline));
            tools.validation_only=true;
            assert!(matches!(tools.validation_binding_data(),Err(AdmissionFailure::Inventory)));
            tools.validation_only=false;
            assert!(tools.recovery_binding_data().is_err());
            assert!(tools.original.records.is_empty());
        }
        // Empty originals can still be independently consumed; no IO/native
        // inspector was entered by these DATA refusals.
        assert_eq!(tools.settle_originals(&mut |_|false),CloseOutcome::Settled);
        assert!(tools.settled());
    }
    #[test]
    fn ios_validation_tools_need_original_inspector_and_never_grant_build_or_recovery() {
        let end = Instant::now();
        let (_audit, audit) = watch::channel(end);
        let (_stop, stop) = watch::channel(false);
        let mut tools = IOSXcodeSlots::new(audit);
        // No native entry: without the original inspector's ACL arm, refuse
        // before real_user/open. A constructed Book is not an admitted loan.
        assert!(matches!(tools.inspect_validation_once(end, &stop), Err(AdmissionFailure::AlreadyUsed)));
        assert!(!tools.original.started && tools.original.records.is_empty());
        assert!(!tools.validation_only && tools.signing.is_none());
        assert!(tools.validation_binding_data().is_err());

        // Merely selecting the closed DATA mode/indices cannot manufacture
        // retained originals, and the old build/signing/recovery projections
        // remain unavailable even before considering the missing ACL custody.
        tools.validation_only = true;
        tools.signing = Some([3, 4, 5]);
        assert!(matches!(tools.binding_data(), Err(AdmissionFailure::Inventory)));
        assert!(matches!(tools.signing_binding_data(), Err(AdmissionFailure::Inventory)));
        assert!(matches!(tools.recovery_binding_data(), Err(AdmissionFailure::Inventory)));
        assert!(tools.validation_binding_data().is_err());
        assert_eq!(tools.retained_original_count(), None);
        assert!(!tools.original.started && tools.original.records.is_empty());
    }
}

// Test-only DATA calls over the existing nested Android owners.
// Constructors remain inert; no original native frame or descriptor is minted.
#[cfg(test)]
pub(crate) fn installed_android_data_check() -> bool {
    android_runtime::assert_inert_arm_data_contract();
    android_tools::assert_inert_arm_data_contract();
    android_runtime::fd_cleanup_data_check()
}
#[cfg(test)]
mod installed_android_data_tests {
    #[test]
    fn original_android_data_contracts() {
        assert!(super::installed_android_data_check());
    }
}


// The fixed vault helper has separate code/input authority from Python passive/
//edit profiles. Reuse the protected-original/claim pattern and Slice A custody,
//not the runtime selector or a caller-provided executable/roster.
pub(crate) struct VaultHelperSlots{
    original:native::vault_helper_filesystem::CodeOriginals,inspected:bool,claimed:bool,postchecked:bool,
    first:Option<(AdmissionFailure,Instant)>,
    #[cfg(not(feature="macos-android-registration-helper"))]
    command:native::vault_helper_launch::FixedCommand,
}
impl VaultHelperSlots{
    pub(crate) fn new()->Self{Self{original:native::vault_helper_filesystem::CodeOriginals::new(),
        inspected:false,claimed:false,postchecked:false,first:None,
        #[cfg(not(feature="macos-android-registration-helper"))]
        command:native::vault_helper_launch::FixedCommand::new(),
    }}
    fn fail(&mut self,problem:AdmissionFailure)->AdmissionFailure{
        if self.first.is_none(){self.first=Some((problem,Instant::now()));}problem
    }
    pub(crate) fn first_failure(&self)->Option<(AdmissionFailure,Instant)>{
        match(self.first,self.original.first_failure()){
            (Some(a),Some((_,at))) if at<a.1=>Some((AdmissionFailure::Native,at)),
            (None,Some((_,at)))=>Some((AdmissionFailure::Native,at)),(a,_)=>a,
        }
    }
    fn acquire_for_command(&mut self,stop:&mut dyn FnMut()->bool)->Result<()>{
        #[cfg(not(feature="macos-android-registration-helper"))]
        {self.original.acquire_for_helper_launch(stop).map_err(|_|AdmissionFailure::Ownership)}
        #[cfg(feature="macos-android-registration-helper")]
        {let _=stop;Err(AdmissionFailure::Ownership)} // No vault transport in the Android helper role.
    }
    pub(crate) fn inspect_once(&mut self,stop:&mut dyn FnMut()->bool)->Result<()>{
        if self.inspected || self.claimed || self.first.is_some(){return Err(self.fail(AdmissionFailure::AlreadyUsed));}
        let result=(||{
            let expected=option_env!("MRK_MACOS_VAULT_HELPER_SHA256").ok_or(AdmissionFailure::Inventory)?;
            let size=option_env!("MRK_MACOS_VAULT_HELPER_BYTES").and_then(|s|s.parse::<u64>().ok()).ok_or(AdmissionFailure::Inventory)?;
            if !sha(expected) || size==0 || size>32*1024*1024{return Err(AdmissionFailure::Inventory);}
            self.acquire_for_command(stop)?;
            if self.original.helper_bytes()!=Some(size){return Err(AdmissionFailure::Inventory);}
            let mut hash=Sha256::new();let mut count=0u64;let mut block=[0u8;65536];
            loop{
                if stop(){return Err(AdmissionFailure::Stopped);}
                let n=unistd::read(self.original.helper_fd().map_err(|_|AdmissionFailure::Unknown)?,&mut block).map_err(native_error)?;
                if n==0{break;}
                count=count.checked_add(n as u64).ok_or(AdmissionFailure::Bounds)?;
                if count>size{return Err(AdmissionFailure::Inventory);}hash.update(&block[..n]);
            }
            if count!=size || hex_encode(&hash.finalize())!=expected{return Err(AdmissionFailure::Inventory);}
            self.original.recheck(stop).map_err(|_|AdmissionFailure::Identity)?;Ok(())
        })();
        if let Err(p)=result{self.fail(p);}else{self.inspected=true;}result
    }
    pub(crate) fn prepare_command(&mut self)->Result<()>{
        if !self.inspected || self.claimed || self.first_failure().is_some(){return Err(self.fail(AdmissionFailure::AlreadyUsed));}
        #[cfg(not(feature="macos-android-registration-helper"))]
        let result=self.command.prepare(&mut self.original).map_err(|_|AdmissionFailure::Unknown);
        #[cfg(feature="macos-android-registration-helper")]
        let result=Err(AdmissionFailure::Ownership);
        if let Err(p)=result{self.fail(p);}result
    }
    pub(crate) fn prepare_local_command(&mut self,lease:std::sync::Arc<native::local_project_lease::ProjectLease>)->Result<()>{
        if !self.inspected || self.claimed || self.first_failure().is_some(){return Err(self.fail(AdmissionFailure::AlreadyUsed));}
        #[cfg(not(feature="macos-android-registration-helper"))]
        let result=self.command.prepare_local(&mut self.original,lease).map_err(|_|AdmissionFailure::Unknown);
        #[cfg(feature="macos-android-registration-helper")]
        let result={let _=lease;Err(AdmissionFailure::Ownership)};
        if let Err(p)=result{self.fail(p);}result
    }
    pub(crate) fn command_ready(&self)->bool{
        #[cfg(not(feature="macos-android-registration-helper"))]
        {self.command.ready()}
        #[cfg(feature="macos-android-registration-helper")]
        {false}
    }
    fn command_storage_empty(&self)->bool{
        #[cfg(not(feature="macos-android-registration-helper"))]
        {self.command.storage_empty()}
        #[cfg(feature="macos-android-registration-helper")]
        {true}
    }
    pub(crate) fn retire_command_storage(&mut self){
        #[cfg(not(feature="macos-android-registration-helper"))]
        self.command.retire_prepared_storage();
    }
    pub(crate) fn claim_once(&mut self)->Result<()>{
        if !self.inspected || self.claimed || !self.command_ready() || self.first_failure().is_some(){return Err(self.fail(AdmissionFailure::AlreadyUsed));}
        self.claimed=true;Ok(())
    }
    pub(crate) fn spawn_original(&mut self)->std::io::Result<std::process::Child>{
        if !self.claimed || self.first_failure().is_some(){return Err(std::io::ErrorKind::PermissionDenied.into());}
        #[cfg(not(feature="macos-android-registration-helper"))]
        {self.command.spawn_once(&mut self.original)}
        #[cfg(feature="macos-android-registration-helper")]
        {Err(std::io::ErrorKind::PermissionDenied.into())}
    }
    pub(crate) fn check_after_use(&mut self,stop:&mut dyn FnMut()->bool)->Result<()>{
        if !self.claimed || self.postchecked{return Err(self.fail(AdmissionFailure::AlreadyUsed));}
        let result=self.original.recheck(stop).map_err(|_|AdmissionFailure::Identity);
        if let Err(p)=result{self.fail(p);}else{self.postchecked=true;}result
    }
    pub(crate) fn check_gate_after_exit(&mut self,expired:&mut dyn FnMut()->bool)->Result<()>{
        // A prior F still permits this original cleanup operation. Native ACL
        // ambiguity is not cleared, and the normal code recheck stays strict.
        if !self.claimed{return Err(self.fail(AdmissionFailure::AlreadyUsed));}
        let result=self.original.check_worker_gate_after_exit(expired).map_err(|_|AdmissionFailure::Identity);
        if let Err(p)=result{self.fail(p);}result
    }
    pub(crate) fn settle_originals(&mut self,expired:&mut dyn FnMut(Option<(AdmissionFailure,Instant)>)->bool)->bool{
        let first=self.first;
        self.original.release_code(&mut |failure|{
            let combined=match(first,failure){(Some(a),Some((_,at))) if at<a.1=>Some((AdmissionFailure::Native,at)),
                (None,Some((_,at)))=>Some((AdmissionFailure::Native,at)),(a,_)=>a};expired(combined)
        })
    }
    pub(crate) fn settle_gate(&mut self,expired:&mut dyn FnMut(Option<(AdmissionFailure,Instant)>)->bool)->bool{
        let first=self.first;
        self.original.release_worker_gate(&mut |failure|{
            let combined=match(first,failure){(Some(a),Some((_,at))) if at<a.1=>Some((AdmissionFailure::Native,at)),
                (None,Some((_,at)))=>Some((AdmissionFailure::Native,at)),(a,_)=>a};expired(combined)
        })
    }
    pub(crate) fn code_settled(&self)->bool{self.original.code_settled() && self.command_storage_empty()}
    pub(crate) fn gate_facts(&self)->native::vault_helper_filesystem::WorkerGateFacts{self.original.worker_gate_facts()}
    pub(crate) fn settled(&self)->bool{self.original.settled() && self.command_storage_empty()}
    pub(crate) fn retained_bytes(&self)->Option<usize>{self.original.retained_bytes()?.checked_add(std::mem::size_of::<Self>())}
}

impl ArtifactInspectionRuntimeSlots {
    /// Called in the SAME inspection worker after runtime inspection. Only the
    /// actual retained catalog loan can nominate its fixed protected root.
    pub(crate) fn bind_artifact_tools(&mut self,source:&crate::saved_command_owner::ArtifactToolLoan,
        profile:crate::artifact_inspection_protocol::Profile,end:Instant,stop:&watch::Receiver<bool>)
        ->std::result::Result<crate::android_build_protocol::ToolchainBinding,BridgeError>{
        let result=(||->Result<crate::android_build_protocol::ToolchainBinding>{
            if self.settlement||self.acquisition.is_some()||self.selection.is_none(){return Err(AdmissionFailure::AlreadyUsed);}
            let selected=source.selected_data().ok_or(AdmissionFailure::Identity)?;
            let book=self.inspection.as_mut().ok_or(AdmissionFailure::Unknown)?;
            if !book.inspected||book.prepared||!book.admission_custody_ready(){return Err(AdmissionFailure::AlreadyUsed);}
            // Actual root-only original. The core separately authenticates the
            // complete selected provider inventory before any read-only tool.
            let selected_root=selected.root_data();
            let root=book.chain(&selected_root,end,stop)?;
            let id=book.records[root].identity.ok_or(AdmissionFailure::Identity)?;
            if id.mode&0o7777!=0o555||id.uid!=0||id.gid!=0||id.flags!=0{return Err(AdmissionFailure::Ownership);}
            native::no_xattrs(book.fd(root)?.as_fd()).map_err(native_error)?;
            book.check_name(root,end,stop)?;
            if !source.current(){return Err(AdmissionFailure::Identity);}
            let profile=match profile{
                crate::artifact_inspection_protocol::Profile::MacosArm64=>crate::android_build_protocol::Profile::MacArm64,
                crate::artifact_inspection_protocol::Profile::MacosX64=>crate::android_build_protocol::Profile::MacX64,
                crate::artifact_inspection_protocol::Profile::LinuxX64|crate::artifact_inspection_protocol::Profile::WindowsX64=>return Err(AdmissionFailure::Identity),
            };
            crate::android_build_protocol::ToolchainBinding::new_macos_data(profile,&selected_root,crate::android_build_protocol::RootIdentity{
                device:u64::try_from(id.dev).map_err(native_error)?.to_string(),inode:id.ino.to_string(),mode:u32::from(id.mode),uid:id.uid,gid:id.gid},selected).map_err(native_error)
        })();
        if let Err(failure)=&result{if let Some(book)=self.inspection.as_ref(){book.note_acl(*failure,Instant::now());}}
        result.map_err(|_|BridgeError::unavailable("The selected artifact inspector tool source changed or could not be admitted."))
    }
}

#[cfg(test)]
mod ios_upload_tools_tests {
    use super::*;
    #[test]
    fn ios_upload_projection_requires_actual_selected_originals_not_validation_mode(){
        let end=Instant::now()+std::time::Duration::from_secs(30);let(_sender,audit)=watch::channel(end);
        let mut tools=IOSXcodeSlots::new(audit);
        assert!(tools.upload_binding_data().is_err());assert!(tools.validation_binding_data().is_err());
        tools.validation_only=true;assert!(tools.upload_binding_data().is_err());tools.validation_only=false;
        tools.upload=Some((0,0));assert!(tools.binding_data().is_err());assert!(tools.signing_binding_data().is_err());
        assert!(tools.validation_binding_data().is_err()&&tools.recovery_binding_data().is_err());
        assert!(tools.upload_binding_data().is_err());
        assert_eq!(tools.settle_originals(&mut |_|false),CloseOutcome::Settled);
    }
    // Same production owner against a genuine companion-created tree. This
    // test never prepares /Applications, executes Xcode, or claims an archive.
    #[test]
    #[ignore = "requires successful companion first/repeat on this same disposable Mac"]
    fn ios_managed_archive_actual_tools_pre_post_and_positive_consume() {
        assert!(!unistd::getuid().is_root() && !unistd::geteuid().is_root());
        let end = Instant::now() + std::time::Duration::from_secs(30);
        let (_audit_sender, audit) = watch::channel(end);
        let (_stop_sender, stop) = watch::channel(false);
        let mut tools = IOSXcodeSlots::new(audit);
        let mut stage = "acl-arm";
        let observed = (|| -> Result<usize> {
            tools.arm_acl_once(end, &stop)?;
            stage = "managed-archive-inspection";
            tools.inspect_once(end, &stop)?;
            stage = "managed-original-projection";
            if !matches!(tools.managed, Some(IOSManagedSelection::Present { .. }))
                || tools.alias.is_some()
                || tools.developer_path.as_deref() != Some(Path::new(crate::ios_toolchain::MANAGED_DEVELOPER))
            { return Err(AdmissionFailure::Inventory); }
            let count = tools.retained_original_count().ok_or(AdmissionFailure::Unknown)?;
            if count != 14 { return Err(AdmissionFailure::Inventory); }
            let binding = tools.binding_data()?;
            let data = serde_json::to_value(&binding).map_err(native_error)?;
            let sdk = tools.sdk_path.as_ref().and_then(|path| path.to_str()).ok_or(AdmissionFailure::Inventory)?;
            let sdk_parent = Path::new(crate::ios_toolchain::MANAGED_DEVELOPER)
                .join("Platforms/iPhoneOS.platform/Developer/SDKs");
            if data.get("developerDir").and_then(|value| value.as_str()) != Some(crate::ios_toolchain::MANAGED_DEVELOPER)
                || data.get("sdk").and_then(|value| value.as_str()) != Some(sdk)
                || Path::new(sdk).parent() != Some(sdk_parent.as_path())
                || tools.executable.is_none() || tools.sdk.is_none()
                || tools.upload_binding_data().is_ok() || tools.signing_binding_data().is_ok()
                || tools.validation_binding_data().is_ok() || tools.recovery_binding_data().is_ok()
            { return Err(AdmissionFailure::Inventory); }
            stage = "pre";
            tools.check_before_spawn(end, &stop)?;
            stage = "post";
            tools.check_after_use(end)?;
            Ok(count)
        })();
        // Every entered original is independently consumed before reporting a
        // failed predicate. The original senders and endpoint remain alive.
        let closed = tools.settle_originals(&mut |_| Instant::now() >= end);
        assert_eq!(closed, CloseOutcome::Settled, "stage={stage} cleanup=unconfirmed");
        assert!(tools.settled(), "stage={stage} cleanup=unconfirmed");
        assert!(observed.is_ok(), "stage={stage} cleanup=closed reason={:?}", observed.err());
    }
    // Actual Mac filesystem/ACL originals only. No process, Keychain, Store,
    // code signing, selected-tool execution or SDK lookup occurs in this test.
    #[test]
    fn ios_upload_actual_selected_tools_pre_post_and_positive_consume(){
        let end=Instant::now()+std::time::Duration::from_secs(30);
        let(_audit_sender,audit)=watch::channel(end);let(_stop_sender,stop)=watch::channel(false);
        let mut tools=IOSXcodeSlots::new(audit);
        let mut stage="acl-arm";
        let observed=(||->Result<usize>{
            tools.arm_acl_once(end,&stop)?;stage="selected-inspection";tools.inspect_upload_once(end,&stop)?;
            stage="original-projection";
            let count=tools.retained_original_count().ok_or(AdmissionFailure::Unknown)?;
            let expected=match tools.managed {
                Some(IOSManagedSelection::Present{..})=>13,
                Some(IOSManagedSelection::AbsentNamespace{..})=>14,
                Some(IOSManagedSelection::AbsentFinal{..})=>15,
                None=>return Err(AdmissionFailure::Inventory),
            };
            // Compare the genuine Book count, not its Vec allocation reserve.
            if count!=expected{return Err(AdmissionFailure::Inventory);}
            if !matches!(tools.upload_binding_data()?,crate::local_store_execute_protocol::NativeTools::Ios{..}){return Err(AdmissionFailure::Inventory);}
            if tools.binding_data().is_ok()||tools.validation_binding_data().is_ok()||tools.recovery_binding_data().is_ok(){return Err(AdmissionFailure::Inventory);}
            stage="pre";tools.check_before_spawn(end,&stop)?;stage="post";tools.check_after_use(end)?;Ok(count)
        })();
        // Closed labels from this fixed original layout, never a selected path,
        // record name, UID, identity or unbounded native diagnostic.
        let slot=match tools.original.records.last().map(|record| record.name.as_str()) {
            None=>"none", Some("/")=>"root", Some("usr")=>"usr", Some("bin")=>"bin", Some("security")=>"security",
            Some("codesign")=>"codesign", Some("openssl")=>"openssl", Some("xcrun")=>"xcrun", Some("Library")=>"library",
            Some("MobileReleaseKitDeveloper")=>"managed-namespace", Some("Applications")=>"applications",
            Some("Contents")=>"contents", Some("Developer")=>"developer", Some("Xcode.app")=>"selected-app",
            Some(name) if crate::ios_toolchain::sibling_target(name)==Some(name)=>"selected-app", _=>"unexpected-layout",
        };
        // Independent consume even when any inspection/PRE/POST above refused.
        let closed=tools.settle_originals(&mut |_|Instant::now()>=end);
        assert_eq!(closed,CloseOutcome::Settled,"stage={stage} slot={slot} cleanup=unconfirmed");
        assert!(tools.settled(),"stage={stage} slot={slot} cleanup=unconfirmed");
        assert!(observed.is_ok(),"stage={stage} slot={slot} cleanup=closed reason={:?}",observed.err());
    }
}
