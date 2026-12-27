//! Public listing-image selection, borrowing the existing original document
//! slot, source book, native dialog, coordinator, STOP and retirement machinery.
//! Only safe metadata is projected. A batch is never a credential or a retry.
use super::*;
use crate::{edit_protocol::{Capability as EditCapability, EditAvailability, EditDomain},
    metadata_images_commands::{SelectionCancel, SelectionStart}, metadata_images_edit_protocol::{self as wire,
        Selection, SelectionPhase as ImagePhase, SelectionReason as ImageReason, SelectionSettlement as ImageSettlement}};
use std::path::PathBuf;

// Partition the SAME1MiB control charge; the Mac result buffers do not increase
// payload credit. The native/Rust batch and moved PathBufs fit128KiB, original
// source/path/name/ancestry rosters512KiB, two bounded metadata projections
//256KiB, with128KiB for shared GUI/scalar/EOF controls. Provider-internal
// selection storage/allocator/renderer/whole-process RSS is not this contract.
const NATIVE_IMAGE_CONTROL_RESERVE: usize = 128 * 1024;
const SOURCE_IMAGE_CONTROL_RESERVE: usize = 512 * 1024;
const PROJECTION_CONTROL_RESERVE: usize = 256 * 1024;
const GUI_CONTROL_RESERVE: usize = 128 * 1024;
const CONTROL_RESERVE: usize = NATIVE_IMAGE_CONTROL_RESERVE + SOURCE_IMAGE_CONTROL_RESERVE
    + PROJECTION_CONTROL_RESERVE + GUI_CONTROL_RESERVE;
#[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
const _: () = {
    assert!(mrk_macos_installed_native::PUBLIC_IMAGE_CONTROL_BYTES <= NATIVE_IMAGE_CONTROL_RESERVE);
    assert!(asset_source::PUBLIC_IMAGES_SOURCE_CONTROL_BYTES <= SOURCE_IMAGE_CONTROL_RESERVE);
};
// Separate from image controls: two bounded 64-record GitHub journals and
// their current reviews/run, connection material, evidence and settled quit
// controls may coexist with an image selection. Each typed journal has a
// 256KiB wire ceiling; 1MiB EACH covers its bounded Vec/String capacities and
// the private review copy. The remaining 1MiB covers connection (64KiB wire),
// evidence (64KiB wire, fixed small row rosters), quit and document cells.
// This is charged INSIDE the same session quota, not extra raw-byte credit or
// a claim about GUI/provider, allocator, renderer or whole-process RSS.
const DOCUMENT_CONTROL_RESERVE: usize = 3 * 1024 * 1024;
const SELECTION_STATUS_LIMIT: usize = 32 * 1024;

#[cfg(all(test, target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
impl DocumentBinding {
    pub(crate) fn assert_installed_macos_images_control_contract() {
        // Associated DATA check: no DocumentBinding/OriginalWork or permission
        // is constructed. Also called explicitly by the harness=false entry.
        assert_eq!(CONTROL_RESERVE, 1024 * 1024);
        assert_eq!(wire::MAX_FILES, mrk_macos_installed_native::PUBLIC_IMAGE_COUNT);
        assert_eq!(asset_source::PATH_LIMIT + 1, mrk_macos_installed_native::PUBLIC_IMAGE_PATH_BYTES);
        assert!(mrk_macos_installed_native::PUBLIC_IMAGE_CONTROL_BYTES <= NATIVE_IMAGE_CONTROL_RESERVE);
        assert!(asset_source::PUBLIC_IMAGES_SOURCE_CONTROL_BYTES <= SOURCE_IMAGE_CONTROL_RESERVE);
        assert!(2 * SELECTION_STATUS_LIMIT * 4 <= PROJECTION_CONTROL_RESERVE);
    }
}

#[derive(Clone, Copy)]
struct Failure { reason: Reason, at: Instant, unknown: bool }
#[derive(Default)]
pub(super) struct FailureLatch { first: Option<Failure>, pending: bool }
impl FailureLatch {
    fn record(&mut self, reason: Reason, at: Instant) {
        match &mut self.first {
            None => { self.first = Some(Failure { reason, at, unknown: reason == Reason::CleanupUnknown }); self.pending = true; },
            Some(first) => {
                if at < first.at { first.at = at; first.reason = reason; self.pending = true; }
                if reason == Reason::CleanupUnknown && !first.unknown { first.unknown = true; self.pending = true; }
            },
        }
    }
    fn take_pending(&mut self) -> Option<Failure> {
        if !std::mem::take(&mut self.pending) { return None; } self.first
    }
}

// The source callback may run with SourceBook held. It never takes/re-enters
// the document/source/child/GUI mutexes, schedules work or performs cleanup.
// Its timestamp is sampled BEFORE this small latch's lock. The existing
// coordinator wake/expiry projects it through the original Slot::stop clock.
pub(super) fn source_failure(owner: &Arc<OriginalWork>, reason: Reason) {
    source_failure_at(owner, reason, Instant::now());
}
fn source_failure_at(owner: &Arc<OriginalWork>, reason: Reason, at: Instant) {
    {
        let (mut latch, poisoned) = match owner.image_failure.lock() {
            Ok(latch) => (latch, false), Err(error) => (error.into_inner(), true),
        };
        latch.record(reason, at);
        if poisoned { latch.record(Reason::CleanupUnknown, at); }
    }
    owner.stop();
}
pub(super) fn observe_failure(state: &mut DocumentState) -> bool {
    let Some(slot) = state.slot.as_mut().filter(|slot| slot.operation.images()) else { return false; };
    let failure = {
        let (mut latch, poisoned) = match slot.owner.image_failure.lock() {
            Ok(latch) => (latch, false), Err(error) => (error.into_inner(), true),
        };
        if poisoned { latch.record(Reason::CleanupUnknown, Instant::now()); }
        latch.take_pending()
    };
    let Some(failure) = failure else { return false; };
    if slot.source == SourceState::Pending { slot.source = SourceState::Refused; }
    slot.stop(failure.reason, failure.at);
    state.unknown |= failure.unknown;
    true
}

pub(super) struct Binding {
    operation_id: String, project_id: String, context: wire::Context,
    pub(super) root: asset_source::RegisteredRoot, generation: u32,
    selection_token: Token, pub(super) byte_limit: usize,
}
impl Binding {
    pub(super) fn retained_bytes(&self) -> Option<usize> {
        std::mem::size_of::<Self>().checked_add(2 * std::mem::size_of::<usize>())?
            .checked_add(self.operation_id.capacity())?.checked_add(self.project_id.capacity())?
            .checked_add(self.context.locale.capacity())?.checked_add(self.context.asset_type.capacity())?
            .checked_add(self.root.path.capacity())?.checked_add(self.selection_token.0.capacity())
    }
    fn matches(&self, generation: u32, root: &asset_source::RegisteredRoot) -> bool { self.generation == generation && self.root == *root }
    fn initial(&self) -> Selection {
        Selection { operation_id: self.operation_id.clone(), project_id: self.project_id.clone(), platform: self.context.platform,
            locale: self.context.locale.clone(),
            asset_type: self.context.asset_type.clone(), phase: ImagePhase::Selecting, reason: ImageReason::None,
            settlement: ImageSettlement::Pending, selection_token: None, items: Vec::new() }
    }
}

pub(super) struct Registry {
    active: Option<Selection>, last: Option<Selection>,
    status_revision: u32, status_bytes: Vec<u8>,
}
impl Registry {
    pub(super) fn new() -> Self { Self { active: None, last: None, status_revision: 0, status_bytes: Vec::new() } }
    fn row(&self, id: &str) -> Option<&Selection> {
        self.active.as_ref().filter(|row| row.operation_id == id)
            .or_else(|| self.last.as_ref().filter(|row| row.operation_id == id))
    }
    pub(super) fn retained_bytes(&self) -> Option<usize> {
        let mut total = std::mem::size_of::<Self>().checked_add(self.status_bytes.capacity())?;
        for row in self.active.iter().chain(&self.last) {
            total = total.checked_add(row.operation_id.capacity())?.checked_add(row.project_id.capacity())?
                .checked_add(row.locale.capacity())?.checked_add(row.asset_type.capacity())?
                .checked_add(row.selection_token.as_ref().map_or(0, String::capacity))?
                .checked_add(row.items.capacity().checked_mul(std::mem::size_of::<wire::SelectedItem>())?)?;
            for item in &row.items {
                total = total.checked_add(item.item_id.capacity())?.checked_add(item.display_name.capacity())?.checked_add(item.sha256.capacity())?;
            }
        }
        Some(total)
    }
}

pub(super) fn pending(state: &DocumentState) -> bool {
    state.slot.as_ref().is_some_and(|slot| slot.operation.images() && (slot.phase != Phase::Idle || !slot.owner.resources_settled()))
}
fn published_selection(slot: &Slot, binding: &Arc<Binding>) -> bool {
    slot.operation.images() && slot.images.as_ref().is_some_and(|original| Arc::ptr_eq(original, binding))
        && slot.phase == Phase::Selected && slot.reason == Reason::None && slot.cleanup_end.is_none()
        && slot.settlement == Settlement::Known && slot.image_batch.is_some()
        && slot.source == SourceState::Captured && !slot.owner.stopped()
        && slot.selection.as_ref() == Some(&binding.selection_token)
}
pub(super) fn own_settled_selection(slot: &Slot, binding: &Arc<Binding>) -> bool {
    published_selection(slot, binding) && slot.owner.project_path_settled(true)
}
fn matched_selection(state: &DocumentState, project_id: &str, selection_token: &str) -> Option<(Arc<Binding>, Arc<OriginalWork>)> {
    let slot = state.slot.as_ref().filter(|slot| slot.operation.images()
        && slot.selection.as_ref().is_some_and(|token| token.0 == selection_token))?;
    let binding = slot.images.as_ref().filter(|binding| binding.project_id == project_id
        && binding.selection_token.0 == selection_token)?;
    Some((binding.clone(), slot.owner.clone()))
}
fn consumed_selection(slot: &Slot) -> bool {
    // Set only by the successful one-way enqueue below after strict original
    // finality. Transient try-lock contention cannot turn it into Cancel or
    // grant cancellation authority over the separate active edit owner.
    slot.operation.images() && slot.phase == Phase::Idle && slot.reason == Reason::None && slot.cleanup_end.is_none()
        && slot.settlement == Settlement::Known && slot.image_batch.is_none() && slot.selection.is_none() && slot.source == SourceState::Captured
}
fn reason(reason: Reason, captured: bool) -> ImageReason {
    match reason {
        Reason::None => ImageReason::None,
        Reason::UserCancelled => ImageReason::Cancelled,
        Reason::UnsupportedPlatform => ImageReason::UnsupportedPlatform,
        Reason::Unqualified | Reason::Closed => ImageReason::RuntimeUnqualified,
        Reason::InvalidRequest | Reason::UnsupportedFormat | Reason::ProjectOverlap => ImageReason::InvalidSelection,
        Reason::SourceChanged | Reason::ContextStale | Reason::ExclusionUnconfirmed => ImageReason::SourceChanged,
        Reason::Capacity | Reason::MaterialLimit | Reason::ParserLimit => ImageReason::SelectionLimit,
        Reason::Busy => ImageReason::Busy,
        Reason::DocumentLost => ImageReason::WindowLost,
        Reason::Shutdown => ImageReason::Shutdown,
        Reason::Deadline | Reason::ReviewExpired => ImageReason::ActiveTimeout,
        Reason::CleanupUnknown => ImageReason::CleanupUnknown,
        Reason::SourceRefused if !captured => ImageReason::DialogFailed,
        _ => ImageReason::SourceUnavailable,
    }
}
fn refused(reason: ImageReason) -> BridgeError {
    match reason {
        ImageReason::Busy => BridgeError::new("metadata_images_busy", "Finish or cancel the original image selection or operation first."),
        ImageReason::SelectionLimit => BridgeError::new("metadata_images_selection_limit", "Select a smaller image batch, or close unused signing inputs to free session capacity."),
        ImageReason::UnsupportedPlatform | ImageReason::RuntimeUnqualified => BridgeError::unavailable("Public image selection is not qualified in this application profile."),
        ImageReason::SourceChanged => BridgeError::new("metadata_images_source_changed", "The original selection or project changed. Select the files again after the original operation settles."),
        ImageReason::WindowLost | ImageReason::CallerLost => BridgeError::new("metadata_images_owner_lost", "The original window no longer owns this image selection."),
        ImageReason::Shutdown => BridgeError::shutdown(),
        ImageReason::CleanupUnknown => BridgeError::cleanup_unknown(),
        _ => BridgeError::invalid(),
    }
}
fn selection_not_admitted(mut error: BridgeError) -> BridgeError {
    // Method-scoped negative admission fact, never a cleanup/idle receipt for
    // some OTHER original owner. No caller may apply this after installation.
    error.code = "metadata_images_selection_not_admitted".into(); error.retryable = false; error
}
fn import_not_matched() -> BridgeError {
    BridgeError::new("metadata_images_import_not_matched", "This request did not match the original project and image selection. No selection token was consumed and no image edit was started.")
}
fn edit_error_reason(error: &BridgeError) -> Reason {
    match error.code.as_str() {
        "cleanup_unknown" => Reason::CleanupUnknown,
        "shutting_down" => Reason::Shutdown,
        "invalid_edit_owner" => Reason::DocumentLost,
        "busy" | "quit_pending" | "metadata_images_busy" => Reason::Busy,
        "metadata_images_source_changed" => Reason::SourceChanged,
        "metadata_images_selection_limit" => Reason::MaterialLimit,
        "unavailable" | "runtime_unavailable" => Reason::Unqualified,
        _ => Reason::SourceRefused,
    }
}
fn retire_matching_import_failure(state: &mut DocumentState, binding: &Arc<Binding>, owner: &Arc<OriginalWork>,
    edit_claimed: bool, mut error: BridgeError, at: Instant) -> BridgeError {
    let Some(slot) = state.slot.as_mut().filter(|slot| slot.operation.images() && Arc::ptr_eq(&slot.owner, owner)
        && slot.images.as_ref().is_some_and(|original| Arc::ptr_eq(original, binding))) else { return error; };
    // This is the SAME positively matched original, never a lookup by token
    // after expiry/admission. Its STOP irrevocably retires the original token.
    slot.stop(edit_error_reason(&error), at);
    if !edit_claimed && slot.selection.is_none() && owner.stopped() {
        // A narrow fact about THIS Open invocation only: no EditOwner was
        // claimed. Selection cleanup, document/global idle and any other
        // owner's finality remain unknown until their original observations.
        error.code = "metadata_images_import_not_admitted".into(); error.retryable = false;
    }
    error
}

pub(super) fn refresh(state: &mut DocumentState) {
    let Some(slot) = &state.slot else { return; };
    let Some(binding) = slot.images.as_ref().filter(|_| slot.operation.images()) else { return; };
    let Some(mut row) = state.images.row(&binding.operation_id).cloned() else { return; };
    row.selection_token = None;
    if state.unknown || state.exhausted || slot.phase == Phase::Unknown || matches!(slot.settlement, Settlement::Unknown | Settlement::LateKnown) {
        row.phase = ImagePhase::Unknown; row.reason = ImageReason::CleanupUnknown;
        row.settlement = if slot.settlement == Settlement::LateKnown && slot.owner.resources_settled() {
            ImageSettlement::LateKnown
        } else { ImageSettlement::Unknown };
    } else if slot.cleanup_end.is_some() || slot.reason != Reason::None {
        row.reason = reason(slot.reason, slot.source != SourceState::NotRun);
        if slot.phase == Phase::Idle && slot.owner.resources_settled() && !state.retiring {
            row.phase = if slot.reason == Reason::UserCancelled { ImagePhase::Cancelled } else { ImagePhase::Failed };
            row.settlement = ImageSettlement::Known;
        } else {
            row.phase = if slot.source == SourceState::NotRun { ImagePhase::Selecting } else { ImagePhase::Capturing };
            row.settlement = ImageSettlement::Pending;
        }
    } else if published_selection(slot, binding) && !row.items.is_empty() {
        // Publication already latched strict positive original finality.
        // A concurrent read-only custody census cannot regress that receipt
        // merely by temporarily holding a try-lock. Open still rechecks the
        // exact originals and consumes/retire-fails on admission refusal.
        row.phase = ImagePhase::Selected; row.reason = ImageReason::None; row.settlement = ImageSettlement::Known;
        row.selection_token = slot.selection.as_ref().map(|token| token.0.clone());
    } else if consumed_selection(slot) && !row.items.is_empty() {
        // Successful one-way transfer. A consumed selection is not cancelled,
        // and cancelling it must not route into the distinct active EditOwner.
        row.phase = ImagePhase::Selected; row.reason = ImageReason::None; row.settlement = ImageSettlement::Known;
    } else {
        row.phase = if slot.source == SourceState::NotRun { ImagePhase::Selecting } else { ImagePhase::Capturing };
        row.reason = ImageReason::None; row.settlement = ImageSettlement::Pending;
    }
    let terminal = matches!(row.phase, ImagePhase::Selected | ImagePhase::Cancelled | ImagePhase::Failed)
        && row.settlement == ImageSettlement::Known || row.phase == ImagePhase::Unknown && row.settlement == ImageSettlement::LateKnown;
    if terminal {
        if state.images.active.as_ref().is_some_and(|old| old.operation_id == row.operation_id) { state.images.active = None; }
        state.images.last = Some(row);
    } else {
        if state.images.last.as_ref().is_some_and(|old| old.operation_id == row.operation_id) { state.images.last = None; }
        state.images.active = Some(row);
    }
}

// The old idle Slot is retired by install/run_job before image bytes are
// allocated; its controls are not recycled early. Persistent Session.bound
// loans survive that retirement and must be followed even without records.
#[cfg(any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")), all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
mod persistent_memory {
    use super::*;
    use std::{alloc::Layout, mem::size_of};

    // Bookkeeping only: do not enlarge either product roster. Check the actual
    // bound table below. Worst case:40 each payload/material/origin and9 each
    // context/store/key. Live aliases use fewer entries, never extra byte credit.
    const BOUND_ROOTS: usize = 8;
    const IDENTITIES: usize = 3 * RECORD_LIMIT + 6 * BOUND_ROOTS + 3;
    type Count<T> = Result<T, Reason>;
    fn capacity<T>(value: Option<T>) -> Count<T> { value.ok_or(Reason::Capacity) }
    fn arc_bytes<T>() -> Count<usize> {
        let (layout, _) = Layout::new::<[usize; 2]>().extend(Layout::new::<T>()).map_err(|_| Reason::Capacity)?;
        Ok(layout.pad_to_align().size())
    }
    struct Seen { ids: [usize; IDENTITIES], used: usize }
    impl Seen {
        fn new() -> Self { Self { ids: [0; IDENTITIES], used: 0 } }
        fn insert<T>(&mut self, value: &Arc<T>) -> Count<bool> {
            let id = Arc::as_ptr(value) as usize;
            if self.ids[..self.used].contains(&id) { return Ok(false); }
            if self.used == self.ids.len() { return Err(Reason::Capacity); }
            self.ids[self.used] = id; self.used += 1; Ok(true)
        }
    }
    struct Census { bytes: usize, seen: Seen }
    impl Census {
        fn new() -> Self { Self { bytes: CONTROL_RESERVE + DOCUMENT_CONTROL_RESERVE, seen: Seen::new() } }
        fn add(&mut self, bytes: usize) -> Count<()> {
            let total = capacity(self.bytes.checked_add(bytes))?;
            if total > SESSION_BYTES { return Err(Reason::Capacity); }
            self.bytes = total; Ok(())
        }
        fn cells<T>(&mut self, count: usize) -> Count<()> { self.add(capacity(count.checked_mul(size_of::<T>()))?) }
        fn arc<T>(&mut self) -> Count<()> { self.add(arc_bytes::<T>()?) }
        fn heap<T>(&mut self, including_inline: Option<usize>) -> Count<()> {
            self.add(capacity(including_inline.and_then(|bytes| bytes.checked_sub(size_of::<T>())))?)
        }
        fn context(&mut self, value: &Arc<NativeContext>) -> Count<()> {
            if !self.seen.insert(value)? { return Ok(()); }
            self.arc::<NativeContext>()?; self.add(value.draft.capacity())?;
            self.add(value.project_id.capacity())?; self.add(value.project.path.capacity())
        }
        fn origin(&mut self, value: &Arc<OriginWitness>) -> Count<()> {
            if !self.seen.insert(value)? { return Ok(()); }
            self.arc::<OriginWitness>()?; self.heap::<OriginWitness>(value.retained_bytes())
        }
        fn material(&mut self, value: &Arc<Material>) -> Count<()> {
            if !self.seen.insert(value)? { return Ok(()); }
            self.arc::<Material>()?;
            match &value.origin {
                // Different Material allocations may share one original witness.
                MaterialOrigin::Selected(source) => { self.add(source.bytes.capacity())?; self.origin(&source.origin) },
                // StoredBytes and StoredRef are inline in Material; only the
                // retained byte Vec is additional heap, not another owned cell.
                MaterialOrigin::Stored(source) => self.heap::<crate::vault_crypto::StoredBytes>(source.bytes.retained_bytes().ok()),
            }
        }
        fn payload(&mut self, value: &Arc<Payload>) -> Count<()> {
            if !self.seen.insert(value)? { return Ok(()); }
            self.arc::<Payload>()?; self.add(RECORD_METADATA_BYTES)?;
            if let Some(fields) = &value.fields { self.add(capacity(fields.retained_bytes())?)?; }
            if let Some(material) = &value.material { self.material(material)?; } Ok(())
        }
        fn records(&mut self, values: &Vec<Record>) -> Count<()> {
            if values.len() > RECORD_LIMIT { return Err(Reason::Capacity); }
            self.cells::<Record>(values.capacity())?;
            for value in values { self.add(value.key.id.0.capacity())?; self.payload(&value.payload)?; } Ok(())
        }
        fn assignments(&mut self, values: &Vec<Assignment>) -> Count<()> {
            self.cells::<Assignment>(values.capacity())?;
            for value in values { self.add(value.record_id.0.capacity())?; } Ok(())
        }
        fn vault_store(&mut self, value: &Arc<Mutex<crate::vault_store::StoreBook>>) -> Count<()> {
            if !self.seen.insert(value)? { return Ok(()); }
            let book = value.try_lock().map_err(|_| Reason::Busy)?;
            if book.problem() == Some(crate::vault_store::Problem::CleanupUnknown)
                || book.storage_outcome().is_some_and(|outcome| outcome.cleanup == crate::vault_store::Cleanup::Unknown) {
                return Err(Reason::CleanupUnknown);
            }
            if !book.not_started() && !book.operation_quiescent() && !book.settled() { return Err(Reason::Busy); }
            self.arc::<Mutex<crate::vault_store::StoreBook>>()?;
            // Include the Mutex/Arc allocation once; the store helper includes
            // its own inline value and refuses opaque pending/unknown Mac ACLs.
            self.heap::<crate::vault_store::StoreBook>(book.retained_bytes())
        }
        fn vault_key(&mut self, value: &Arc<crate::vault_crypto::VaultKey>) -> Count<()> {
            if !self.seen.insert(value)? { return Ok(()); }
            self.arc::<crate::vault_crypto::VaultKey>()?;
            self.heap::<crate::vault_crypto::VaultKey>(Some(value.retained_bytes()))
        }
        fn loan_backings(&mut self, context: &Arc<NativeContext>, payload: &Arc<Payload>,
            store: &Arc<Mutex<crate::vault_store::StoreBook>>, key: &Arc<crate::vault_crypto::VaultKey>) -> Count<()> {
            self.context(context)?; self.payload(payload)?; self.vault_store(store)?; self.vault_key(key)
        }
        fn vault_session(&mut self, value: &vault::Session) -> Count<()> {
            if value.bound.len() != BOUND_ROOTS { return Err(Reason::Capacity); }
            // data_bytes owns the inline Session/table and every present Box
            // pointee. Loan visitation follows only their shared Arc backings.
            self.add(capacity(value.data_bytes())?)?; self.vault_store(value.store())?;
            if let Some(key) = value.key() { self.vault_key(key)?; }
            for loan in value.bound.iter().flatten() {
                self.loan_backings(&loan.context, &loan.payload, &loan.store, &loan.key)?;
            }
            Ok(())
        }
        fn document(&mut self, state: &DocumentState) -> Count<()> {
            self.records(&state.records)?; self.assignments(&state.assignments)?;
            if let Some(context) = &state.context { self.context(context)?; }
            if let Some(session) = &state.vault { self.vault_session(session)?; } Ok(())
        }
    }
    pub(super) fn persistent_bytes(state: &DocumentState) -> Count<usize> {
        let mut census = Census::new(); census.document(state)?; Ok(census.bytes)
    }

    #[cfg(all(test, debug_assertions))]
    mod tests {
        // Pure no-store DATA on both supported profiles. In particular Mac
        // StoreBook::new allocates a native frame with no Drop cleanup: every
        // store/document fixture is confined to the Linux-only module below.
        use super::*;

        fn context_data() -> Arc<NativeContext> {
            Arc::new(NativeContext { execution_mode: commands::ExecutionMode::Github, revision: 1, project_id: "data-project".into(),
                project: asset_source::RegisteredRoot { path: "/inert/project".into(),
                    identity: asset_source::ProjectIdentity::Posix(asset_source::DirectoryIdentity::synthetic_evidence_identity()) },
                registry_generation: 1, draft: Vec::with_capacity(97), platform: Platform::Android,
                stage: Stage::Candidate, purpose: Purpose::Store })
        }
        fn payload_data() -> Arc<Payload> {
            let fields = commands::own_fields(Kind::GoogleWif,
                &serde_json::json!({"provider": "p".repeat(257), "serviceAccount": null})).ok().expect("inert scalar DATA");
            Arc::new(Payload { kind: Kind::GoogleWif, material: None, fields: Some(fields) })
        }
        #[test]
        fn image_fixed_partition_boundary_overflow_and_incomplete_heap_refuse() {
            assert_eq!((SESSION_BYTES, wire::BATCH_LIMIT, wire::MAX_FILES), (64 * 1024 * 1024, 24 * 1024 * 1024, 10));
            assert_eq!((CONTROL_RESERVE, DOCUMENT_CONTROL_RESERVE, RECORD_LIMIT, BOUND_ROOTS), (1024 * 1024, 3 * 1024 * 1024, 32, 8));
            assert_eq!(raw_allowance_from_persistent(SESSION_BYTES - wire::BATCH_LIMIT), Ok(wire::BATCH_LIMIT));
            assert_eq!(raw_allowance_from_persistent(SESSION_BYTES - 1), Ok(1));
            for bytes in [SESSION_BYTES, SESSION_BYTES + 1, usize::MAX] {
                assert_eq!(raw_allowance_from_persistent(bytes), Err(Reason::Capacity));
            }
            let mut census = Census::new(); let before = census.bytes;
            assert_eq!(census.add(usize::MAX), Err(Reason::Capacity));
            assert_eq!(census.cells::<u64>(usize::MAX), Err(Reason::Capacity));
            assert_eq!(census.heap::<Payload>(None), Err(Reason::Capacity));
            assert_eq!(census.heap::<Payload>(Some(size_of::<Payload>() - 1)), Err(Reason::Capacity));
            assert_eq!(census.bytes, before);
            assert!(size_of::<Census>() <= GUI_CONTROL_RESERVE);
        }
        #[test]
        fn image_identity_set_keeps_distinct_allocations_and_refuses_the_148th() {
            assert_eq!(IDENTITIES, 147);
            let values: Vec<_> = (0..IDENTITIES).map(|_| Arc::new(7u32)).collect();
            let alias = values[0].clone(); let mut seen = Seen::new();
            for value in &values { assert_eq!(seen.insert(value), Ok(true)); }
            assert_eq!(seen.insert(&alias), Ok(false));
            assert_eq!(seen.insert(&Arc::new(7u32)), Err(Reason::Capacity));
            assert_eq!(seen.insert(&values[0]), Ok(false));
        }
        #[test]
        fn image_record_assignment_payload_and_context_capacities_share_one_census() {
            let payload = payload_data(); let context = context_data();
            let payload_bytes = arc_bytes::<Payload>().unwrap() + RECORD_METADATA_BYTES + payload.fields.as_ref().unwrap().retained_bytes().unwrap();
            let context_bytes = arc_bytes::<NativeContext>().unwrap() + context.draft.capacity() + context.project_id.capacity() + context.project.path.capacity();
            let mut records = Vec::with_capacity(3);
            records.push(Record { key: RecordKey { id: Token(String::with_capacity(71)), revision: 1 }, payload: payload.clone(), mutation_pending: false });
            let mut assignments = Vec::with_capacity(2);
            assignments.push(Assignment { kind: Kind::GoogleWif, record_id: Token(String::with_capacity(83)), record_revision: 1,
                context_revision: 1, availability: AssignmentAvailability::Available });
            let mut census = Census::new(); let before = census.bytes;
            census.records(&records).unwrap(); census.assignments(&assignments).unwrap(); census.context(&context).unwrap();
            assert_eq!(census.bytes - before, records.capacity() * size_of::<Record>() + records[0].key.id.0.capacity()
                + assignments.capacity() * size_of::<Assignment>() + assignments[0].record_id.0.capacity() + payload_bytes + context_bytes);
            let once = census.bytes;
            census.payload(&payload.clone()).unwrap(); census.context(&context.clone()).unwrap(); assert_eq!(census.bytes, once);
            let equal_payload = payload_data(); let equal_context = context_data();
            census.payload(&equal_payload).unwrap(); census.context(&equal_context).unwrap();
            assert_eq!(census.bytes, once + payload_bytes + context_bytes);
            for _ in records.len()..=RECORD_LIMIT {
                records.push(Record { key: RecordKey { id: Token(String::new()), revision: 1 }, payload: payload.clone(), mutation_pending: false });
            }
            assert_eq!(Census::new().records(&records), Err(Reason::Capacity));
        }
        #[test]
        fn image_stored_heap_charges_spare_capacity_not_its_inline_cell_twice() {
            let bytes = Vec::with_capacity(293); let retained = bytes.capacity();
            let stored = crate::vault_crypto::StoredBytes::lifecycle_data(bytes);
            assert!(stored.bytes().is_empty());
            let mut census = Census::new(); let before = census.bytes;
            // Exactly the production Stored material branch; its enclosing
            // Material already owns the inline StoredBytes/StoredRef cells.
            census.heap::<crate::vault_crypto::StoredBytes>(stored.retained_bytes().ok()).unwrap();
            assert_eq!(census.bytes - before, retained);
        }

        #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"))]
        mod linux_store_data {
            // Linux's StoreBook::new is field-only. This fixture is deliberately
            // unavailable on Mac: native frames require original native release.
            use super::*;
            type LoanData = (Arc<NativeContext>, Arc<Payload>, Arc<Mutex<crate::vault_store::StoreBook>>, Arc<crate::vault_crypto::VaultKey>);
            fn loan_data() -> LoanData {
                let id = |byte| crate::vault_format::Id::from_bytes([byte; 16]).unwrap();
                let identity = crate::vault_format::Identity::new(id(1), id(2)).unwrap();
                (context_data(), payload_data(), Arc::new(Mutex::new(crate::vault_store::StoreBook::new())),
                    Arc::new(crate::vault_crypto::lifecycle_data_key(identity)))
            }
            #[test]
            fn image_loan_only_backing_reduces_old_credit_and_reaches_one_byte_boundary() {
                let (context, payload, store, key) = loan_data();
                let mut state = super::super::super::super::tests::empty_state(); state.context = Some(context.clone());
                assert!(state.records.is_empty() && state.vault.is_none());
                // Model the already-counted current context and persistent
                // store/key roots, not an admitted Session. A healthy bound
                // payload can be absent from records while all three alias.
                let old_roots = |census: &mut Census| {
                    census.document(&state).unwrap(); census.vault_store(&store).unwrap(); census.vault_key(&key).unwrap();
                };
                let mut measured = Census::new(); old_roots(&mut measured); let base = measured.bytes;
                measured.loan_backings(&context, &payload, &store, &key).unwrap(); let loan_bytes = measured.bytes - base;
                let expected = arc_bytes::<Payload>().unwrap() + RECORD_METADATA_BYTES + payload.fields.as_ref().unwrap().retained_bytes().unwrap();
                assert_eq!(loan_bytes, expected); // The old census omitted exactly this independent backing.
                assert!(loan_bytes > RECORD_METADATA_BYTES && loan_bytes < wire::BATCH_LIMIT);
                let mut census = Census::new(); old_roots(&mut census);
                // Non-authorizing arithmetic prefix, not a fabricated64MiB
                // document/native allocation. Omitting loan traversal, as the
                // old census did, leaves the full24MiB credit at this boundary.
                census.add(SESSION_BYTES - wire::BATCH_LIMIT - census.bytes).unwrap();
                let omitted_loan_credit = raw_allowance_from_persistent(census.bytes).unwrap();
                census.loan_backings(&context, &payload, &store, &key).unwrap();
                assert_eq!(omitted_loan_credit, wire::BATCH_LIMIT);
                assert_eq!(raw_allowance_from_persistent(census.bytes), Ok(omitted_loan_credit - loan_bytes));
                let once = census.bytes; census.loan_backings(&context, &payload, &store, &key).unwrap(); assert_eq!(census.bytes, once);
                let mut edge = Census::new(); old_roots(&mut edge); edge.add(SESSION_BYTES - 1 - loan_bytes - edge.bytes).unwrap();
                edge.loan_backings(&context, &payload, &store, &key).unwrap();
                assert_eq!(raw_allowance_from_persistent(edge.bytes), Ok(1));
                edge.add(1).unwrap(); assert_eq!(raw_allowance_from_persistent(edge.bytes), Err(Reason::Capacity));
                assert_eq!(edge.add(1), Err(Reason::Capacity)); assert_eq!(edge.add(usize::MAX), Err(Reason::Capacity));
            }
            #[test]
            fn image_current_records_and_loan_roots_deduplicate_but_equal_originals_do_not() {
                let (context, payload, store, key) = loan_data();
                let mut state = super::super::super::super::tests::empty_state();
                state.context = Some(context.clone());
                state.records.push(Record { key: RecordKey { id: Token("a".repeat(32)), revision: 1 }, payload: payload.clone(), mutation_pending: false });
                let mut census = Census::new(); census.document(&state).unwrap(); let before = census.bytes;
                let mut store_key = Census::new(); let control = store_key.bytes;
                store_key.vault_store(&store).unwrap(); store_key.vault_key(&key).unwrap();
                census.loan_backings(&context, &payload, &store, &key).unwrap();
                assert_eq!(census.bytes - before, store_key.bytes - control);
                let once = census.bytes; census.loan_backings(&context.clone(), &payload.clone(), &store.clone(), &key.clone()).unwrap();
                assert_eq!(census.bytes, once);
                let (equal_context, equal_payload, equal_store, equal_key) = loan_data();
                assert_eq!(context.project_id, equal_context.project_id); assert!(payload.kind == equal_payload.kind && key.identity() == equal_key.identity());
                let mut distinct = Census::new(); distinct.loan_backings(&equal_context, &equal_payload, &equal_store, &equal_key).unwrap();
                census.loan_backings(&equal_context, &equal_payload, &equal_store, &equal_key).unwrap();
                assert_eq!(census.bytes - once, distinct.bytes - control);
            }
            #[test]
            fn image_store_mutex_and_arc_are_charged_and_contention_or_poison_refuses() {
                let store = Arc::new(Mutex::new(crate::vault_store::StoreBook::new()));
                let book = store.lock().unwrap(); assert!(book.not_started());
                let expected = arc_bytes::<Mutex<crate::vault_store::StoreBook>>().unwrap()
                    + book.retained_bytes().unwrap() - size_of::<crate::vault_store::StoreBook>();
                assert_eq!(Census::new().vault_store(&store), Err(Reason::Busy)); assert!(book.not_started()); drop(book);
                let mut census = Census::new(); let before = census.bytes;
                census.vault_store(&store).unwrap(); assert_eq!(census.bytes - before, expected);
                census.vault_store(&store.clone()).unwrap(); assert_eq!(census.bytes - before, expected);
                let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _book = store.lock().unwrap(); panic!("inert Linux census poison");
                }));
                assert!(caught.is_err() && store.is_poisoned());
                assert_eq!(Census::new().vault_store(&store), Err(Reason::Busy)); assert!(store.is_poisoned());
            }
            #[test]
            fn image_distinct_selected_materials_share_only_the_original_witness() {
                let source = asset_source::CapturedSource::memory_data(Vec::with_capacity(127)); let first_bytes = source.bytes.capacity();
                let origin = source.origin.clone();
                let second_source = asset_source::CapturedSource { bytes: Vec::with_capacity(263), origin: origin.clone() }; let second_bytes = second_source.bytes.capacity();
                let observation = || credential_format::inspect(credential_format::FileKind::AndroidKeystore, &[], &mut || false).ok().expect("inert empty observation");
                let first = Arc::new(Material { origin: MaterialOrigin::Selected(source), observation: observation() });
                let second = Arc::new(Material { origin: MaterialOrigin::Selected(second_source), observation: observation() });
                let origin_bytes = arc_bytes::<OriginWitness>().unwrap() + origin.retained_bytes().unwrap() - size_of::<OriginWitness>();
                let mut census = Census::new(); let before = census.bytes;
                census.material(&first).unwrap(); assert_eq!(census.bytes - before, arc_bytes::<Material>().unwrap() + first_bytes + origin_bytes);
                let once = census.bytes; census.material(&second).unwrap();
                assert_eq!(census.bytes - once, arc_bytes::<Material>().unwrap() + second_bytes);
                let twice = census.bytes; census.material(&first).unwrap(); census.origin(&origin).unwrap(); assert_eq!(census.bytes, twice);
            }
        }
    }
}
fn persistent_bytes(state: &DocumentState) -> Result<usize, Reason> {
    #[cfg(any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")), all(target_os = "windows", target_arch = "x86_64", target_env = "msvc")))]
    { persistent_memory::persistent_bytes(state) }
    #[cfg(not(any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")), all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))))]
    { let _ = state; Err(Reason::UnsupportedPlatform) }
}
fn raw_allowance_from_persistent(bytes: usize) -> Result<usize, Reason> {
    SESSION_BYTES.checked_sub(bytes).map(|remaining| remaining.min(wire::BATCH_LIMIT))
        .filter(|limit| *limit > 0).ok_or(Reason::Capacity)
}
fn raw_allowance(state: &DocumentState) -> Result<usize, Reason> {
    raw_allowance_from_persistent(persistent_bytes(state)?)
}
fn selected_items(batch: &asset_source::CapturedPublicImageBatch) -> Result<Vec<wire::SelectedItem>, Reason> {
    let mut items = Vec::new(); items.try_reserve_exact(batch.images.len()).map_err(|_| Reason::Capacity)?;
    for image in &batch.images {
        let item = wire::SelectedItem { item_id: image.item_id.clone(), display_name: image.display_name.clone(),
            byte_length: u32::try_from(image.bytes.len()).map_err(|_| Reason::MaterialLimit)?, sha256: image.sha256.clone() };
        if !item.valid() { return Err(Reason::SourceRefused); }
        items.push(item);
    }
    Ok(items)
}

pub(super) fn publish(document: &DocumentBinding, state: &mut DocumentState, slot: &mut Slot,
    batch: asset_source::CapturedPublicImageBatch, binding: Arc<Binding>) {
    let admitted = (|| -> Result<Vec<wire::SelectedItem>, Reason> {
        if !slot.operation.images() || !slot.images.as_ref().is_some_and(|original| Arc::ptr_eq(original, &binding))
            || state.images.row(&binding.operation_id).is_none() { return Err(Reason::ContextStale); }
        // The source book is not-started on refusal and settled on success.
        // Require every normal ORIGINAL join, actual response/release, no STOP
        // and consumed multi-result before offering the one-use token.
        if !slot.owner.project_path_settled(true) { return Err(Reason::CleanupUnknown); }
        let selected = document.inner.bridge.native_project(&binding.project_id);
        let (generation, root) = document.registry_result(state, selected, Some(&slot.owner)).map_err(|error| error.reason)?;
        if !binding.matches(generation, &root) { return Err(Reason::SourceChanged); }
        if !(1..=wire::MAX_FILES).contains(&batch.images.len())
            || batch.retained_bytes().is_none_or(|bytes| bytes > binding.byte_limit.saturating_add(CONTROL_RESERVE / 2))
            || batch.images.iter().any(|item| item.item_id == binding.operation_id || item.item_id == binding.selection_token.0) {
            return Err(Reason::MaterialLimit);
        }
        selected_items(&batch)
        })();
    match admitted {
        Ok(items) => {
            if let Some(row) = state.images.active.as_mut().filter(|row| row.operation_id == binding.operation_id) { row.items = items; }
            else { slot.staged = Some(Staged::Images { batch, binding }); slot.stop(Reason::ContextStale, Instant::now()); return; }
            slot.image_batch = Some(batch); slot.selection = Some(binding.selection_token.clone());
            slot.source = SourceState::Captured; slot.phase = Phase::Selected; slot.settlement = Settlement::Known;
        },
        Err(reason) => {
            // Even failed publication retains the original bytes for the shared
            // off-lock retirement; failure never creates or restores a token.
            slot.staged = Some(Staged::Images { batch, binding }); slot.stop(reason, Instant::now());
            if reason == Reason::CleanupUnknown { state.unknown = true; }
        },
    }
}

impl GuiCall {
    pub(crate) fn selected_public_images(&self, paths: Result<Vec<PathBuf>, Reason>) {
        let Some(inner) = self.document.upgrade() else { return; };
        let document = DocumentBinding { inner }; let Some(owner) = self.owner() else { return; };
        let mut state = document.lock();
        let matches = state.slot.as_ref().is_some_and(|slot| slot.operation.images() && Arc::ptr_eq(&slot.owner, &owner));
        if !matches { return; } // Never touch another document's/operation's cell.
        let mut refusal = None;
        if let Some(mut facts) = self.facts() {
            let accepted = facts.accepted && !owner.interrupted();
            match paths {
                Ok(paths) if accepted => {
                    let bounded = (1..=wire::MAX_FILES).contains(&paths.len()) && paths.capacity() <= wire::MAX_FILES
                        && paths.iter().all(|path| path.capacity() <= asset_source::PATH_LIMIT && asset_source::path_hint(path).is_ok());
                    if !bounded { refusal = Some(Reason::MaterialLimit); }
                    else if facts.selected.is_some() { refusal = Some(Reason::CleanupUnknown); }
                    else if let Ok(mut selected) = self.selected_images.lock() {
                        if selected.is_some() { refusal = Some(Reason::CleanupUnknown); } else { *selected = Some(paths); }
                    } else { refusal = Some(Reason::CleanupUnknown); }
                },
                Ok(_) => {},
                Err(reason) => refusal = Some(reason),
            }
            if let Some(reason) = refusal { if facts.refusal.is_none() { facts.refusal = Some(reason); } }
        } else { refusal = Some(Reason::CleanupUnknown); }
        if let Some(reason) = refusal {
            if let Some(slot) = state.slot.as_mut() { slot.stop(reason, Instant::now()); }
        }
        document.bump(&mut state); self.changed();
    }
    // Called only by the common GUI loop after the original native object and
    // callbacks were closed/released. Taking DATA does not grant settlement.
    pub(crate) fn take_public_images(&self) -> Result<Option<Vec<PathBuf>>, Reason> {
        self.selected_images.lock().map(|mut paths| paths.take()).map_err(|_| Reason::CleanupUnknown)
    }
}

impl DocumentBinding {
    fn metadata_images_capability(&self, state: &DocumentState, edit: EditCapability) -> EditCapability {
        let unavailable = |reason| EditCapability { available: false, reason };
        if state.unknown || state.exhausted || self.inner.bridge.supervisor.disabled() { return unavailable(EditAvailability::CleanupUnknown); }
        if state.stopping || self.inner.bridge.supervisor.stopping() { return unavailable(EditAvailability::Shutdown); }
        if !cfg!(any(all(target_os = "linux", target_arch = "x86_64", target_env = "gnu"), all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")), all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))) { return unavailable(EditAvailability::UnsupportedPlatform); }
        if !edit.available { return edit; }
        if !state.lifetime.original_bound() || state.lost_observed || !self.inner.bridge.metadata_images_selection_available() {
            return unavailable(EditAvailability::RuntimeUnqualified);
        }
        self.metadata_images_activity_capability(state, edit)
    }
    // Display-only composition after the unchanged native-profile checks.
    fn metadata_images_activity_capability(&self, state: &DocumentState, edit: EditCapability) -> EditCapability {
        let unavailable = |reason| EditCapability { available: false, reason };
        if let Err(error) = self.common_gate(state, false) {
            return unavailable(match error.reason {
                Reason::CleanupUnknown => EditAvailability::CleanupUnknown,
                Reason::Shutdown => EditAvailability::Shutdown,
                Reason::DocumentLost | Reason::Unqualified | Reason::Closed => EditAvailability::RuntimeUnqualified,
                _ => EditAvailability::OtherEditActive,
            });
        }
        if state.quit_pending || state.retiring || state.lock_pending || state.compatibility_picker_pending
            || state.slot.as_ref().is_some_and(|slot| !slot.operation.images() && (slot.phase != Phase::Idle || !slot.owner.resources_settled()))
            || !self.inner.bridge.edits.can_exit() || !self.inner.bridge.supervisor.can_exit()
            || state.github.native_work_pending() {
            return unavailable(EditAvailability::OtherEditActive);
        }
        edit
    }
    // Called at the first observed image failure, not deferred until the
    // coordinator is finally joined/published. STOP/endpoints remain the
    // original slot's minimum; a late result can never renew the interval.
    fn metadata_images_failed(&self, owner: &Arc<OriginalWork>, reason: Reason) -> Staged {
        source_failure(owner, reason); let mut state = self.lock();
        if state.slot.as_ref().is_some_and(|slot| slot.operation.images() && Arc::ptr_eq(&slot.owner, owner)) {
            observe_failure(&mut state); self.bump(&mut state);
        }
        Staged::Refused(reason)
    }
    fn metadata_images_selection_snapshot_locked(&self, state: &mut DocumentState) -> Result<wire::SelectionStatus, BridgeError> {
        let edit = self.inner.bridge.edits.metadata_images_status()?;
        let capability = self.metadata_images_capability(state, edit.capability);
        self.metadata_images_selection_display_locked(state, edit.window_generation, capability)
    }
    fn metadata_images_selection_display_locked(&self, state: &mut DocumentState, window_generation: String,
        capability: EditCapability) -> Result<wire::SelectionStatus, BridgeError> {
        if state.images.status_revision == u32::MAX { return Err(BridgeError::cleanup_unknown()); }
        refresh(state);
        let mut status = wire::SelectionStatus { schema_version: 1, domain: "metadata_images_selection", window_generation,
            status_revision: state.images.status_revision, capability, active: state.images.active.clone(), last_terminal: state.images.last.clone() };
        // Like installation status, this projection owns its display revision.
        // A peer becoming busy is not a Document edit: bump() would stop that
        // same Git read. Compare the complete bounded wire data so capability,
        // selection, terminal and window changes never share one revision.
        let bytes = crate::edit_protocol::bounded(&status, SELECTION_STATUS_LIMIT)?;
        if bytes != state.images.status_bytes {
            let Some(next) = status_successor(state.images.status_revision) else {
                state.images.status_revision = u32::MAX;
                self.exhaust(state, UnknownOrigin::Exhausted);
                return Err(BridgeError::cleanup_unknown());
            };
            status.status_revision = next;
            let bytes = crate::edit_protocol::bounded(&status, SELECTION_STATUS_LIMIT)?;
            state.images.status_bytes = bytes;
            state.images.status_revision = next;
        }
        Ok(status)
    }
    pub(crate) fn metadata_images_selection_status(&self) -> Result<wire::SelectionStatus, BridgeError> {
        self.reconcile(); let mut state = self.lock(); self.expire(&mut state, Instant::now());
        self.metadata_images_selection_snapshot_locked(&mut state)
    }
    pub(crate) fn metadata_images_selection_cancel(&self, args: SelectionCancel) -> Result<wire::SelectionStatus, BridgeError> {
        if !crate::edit_protocol::token(&args.operation_id) { return Err(BridgeError::invalid()); }
        let mut state = self.lock();
        let row = state.images.row(&args.operation_id).ok_or_else(|| refused(ImageReason::SourceChanged))?;
        let original = state.slot.as_ref().is_some_and(|slot| slot.operation.images()
            && slot.images.as_ref().is_some_and(|binding| binding.operation_id == args.operation_id));
        if !original {
            if matches!(row.settlement, ImageSettlement::Pending | ImageSettlement::Unknown) { return Err(refused(ImageReason::CleanupUnknown)); }
            return self.metadata_images_selection_snapshot_locked(&mut state);
        }
        self.expire(&mut state, Instant::now());
        let slot = state.slot.as_mut().ok_or_else(BridgeError::invalid)?;
        // A successful transfer owns no selection bytes/token. It is not a new
        // cancellation authority for whichever EditOwner is now active.
        if !consumed_selection(slot) && slot.cleanup_end.is_none()
            && !(slot.phase == Phase::Idle && slot.image_batch.is_none() && slot.selection.is_none() && slot.owner.resources_settled()) {
            let now = Instant::now();
            let reason = if slot.owner.endpoint().is_some_and(|end| now >= end) { Reason::Deadline } else { Reason::UserCancelled };
            slot.stop(reason, now); self.bump(&mut state);
        }
        drop(state); self.reconcile();
        self.metadata_images_selection_snapshot_locked(&mut self.lock())
    }
    #[cfg(test)]
    pub(crate) fn metadata_images_edit_admit<T>(&self,
        project_id: impl FnOnce(&DesktopBridge) -> Result<String, BridgeError>,
        enqueue: impl FnOnce(&DesktopBridge, crate::edit_owner::RegisteredEditRoot) -> Result<T, BridgeError>,
    ) -> Result<T, BridgeError> {
        self.metadata_images_edit_admit_published(project_id,|bridge,root,_publisher|enqueue(bridge,root))
    }
    pub(crate) fn metadata_images_edit_admit_published<T>(&self,
        project_id: impl FnOnce(&DesktopBridge) -> Result<String, BridgeError>,
        enqueue: impl FnOnce(&DesktopBridge, crate::edit_owner::RegisteredEditRoot, &RegistrationPublisher) -> Result<T, BridgeError>,
    ) -> Result<T, BridgeError> {
        self.registered_edit_admit_published(EditDomain::MetadataImages, project_id, enqueue)
    }
    #[cfg(test)]
    pub(crate) fn metadata_images_import_admit<T>(&self, project_id:&str, selection_token:&str,
        enqueue:impl FnOnce(&DesktopBridge,crate::edit_owner::RegisteredEditRoot,wire::ImportData,&mut bool)->Result<T,BridgeError>
    )->Result<T,BridgeError>{
        self.metadata_images_import_admit_published(project_id,selection_token,|bridge,root,data,claimed,_publisher|
            enqueue(bridge,root,data,claimed))
    }
    pub(crate) fn metadata_images_import_admit_published<T>(&self, project_id: &str, selection_token: &str,
        enqueue: impl FnOnce(&DesktopBridge, crate::edit_owner::RegisteredEditRoot, wire::ImportData, &mut bool, &RegistrationPublisher) -> Result<T, BridgeError>,
    ) -> Result<T, BridgeError> {
        if !crate::protocol::valid_id(project_id) || !crate::edit_protocol::token(selection_token) { return Err(import_not_matched()); }
        let mut publisher=self.inner.android_registration_control.reserve(RegistrationPublisherKind::General,false)?;
        let result=(|| {
        let mut state = self.lock();
        // Match before expiry/admission. Wrong tokens must not erase or STOP an
        // unrelated original selection; matching failures always retire it.
        let (binding, owner) = matched_selection(&state, project_id, selection_token).ok_or_else(import_not_matched)?;
        let mut edit_claimed = false;
        let result = (|| {
            let registered = self.registered_edit_root_locked_published(&mut state, EditDomain::MetadataImages,
                |_| Ok(project_id.to_owned()), Some(&binding), &mut publisher)?;
            if !binding.matches(registered.generation, &registered.root) { return Err(refused(ImageReason::SourceChanged)); }
            let slot = state.slot.as_mut().filter(|slot| own_settled_selection(slot, &binding))
                .ok_or_else(|| refused(ImageReason::Busy))?;
            slot.selection = None; // Permanent consumption even if enqueue fails.
            let count = slot.image_batch.as_ref().ok_or_else(BridgeError::invalid)?.images.len();
            let mut selected = Vec::new(); selected.try_reserve_exact(count).map_err(|_| refused(ImageReason::SelectionLimit))?;
            let mut protected_objects = Vec::new(); protected_objects.try_reserve_exact(count).map_err(|_| refused(ImageReason::SelectionLimit))?;
            let batch = slot.image_batch.take().ok_or_else(BridgeError::invalid)?;
            for image in batch.images {
                let (device, inode) = image.source_object();
                protected_objects.push(wire::SourceObject { device: device.to_string(), inode: inode.to_string() });
                selected.push(wire::SelectedImageData { item_id: image.item_id, display_name: image.display_name,
                    bytes: image.bytes, sha256: image.sha256 });
            }
            let data = wire::ImportData { context: binding.context.clone(), images: selected, protected_sources: batch.protected_sources, protected_objects };
            // The sole synchronous callback must retain/retire this one moved
            // batch. No restore, byte clone, new token or Open retry on refusal.
            let result = enqueue(&self.inner.bridge, registered, data, &mut edit_claimed, &publisher);
            if result.is_ok() { slot.phase = Phase::Idle; slot.review_end = None; slot.settlement = Settlement::Known; }
            result
        })();
        let result = result.map_err(|error| retire_matching_import_failure(&mut state, &binding, &owner,
            edit_claimed, error, Instant::now()));
        self.bump(&mut state); drop(state);
        result
        })();
        finish_registration_publisher(publisher);
        if result.is_err() { self.reconcile(); }
        result
    }
}

#[cfg(feature = "desktop-shell")]
impl DocumentBinding {
    pub(crate) fn metadata_images_selection_start(&self, app: tauri::AppHandle, args: SelectionStart) -> Result<wire::SelectionStatus, BridgeError> {
        if !crate::protocol::valid_id(&args.project_id) || !args.context().valid() { return Err(selection_not_admitted(BridgeError::invalid())); }
        // Bounded native entropy preparation, like existing edit/GitHub tickets;
        // no paths, source resources, child or file bytes exist at this point.
        let tokens = random_tokens(&mut || false).map_err(|error| selection_not_admitted(refused(reason(error, false))))?;
        if !tokens_distinct(&tokens) { return Err(selection_not_admitted(BridgeError::invalid())); }
        self.reconcile(); let mut state = self.lock(); self.expire(&mut state, Instant::now());
        let edit = self.inner.bridge.edits.metadata_images_status().map_err(selection_not_admitted)?;
        let capability = self.metadata_images_capability(&state, edit.capability);
        if !capability.available {
            return Err(selection_not_admitted(refused(match capability.reason {
                EditAvailability::CleanupUnknown => ImageReason::CleanupUnknown, EditAvailability::Shutdown => ImageReason::Shutdown,
                EditAvailability::OtherEditActive => ImageReason::Busy, EditAvailability::UnsupportedPlatform => ImageReason::UnsupportedPlatform,
                _ => ImageReason::RuntimeUnqualified,
            })));
        }
        idle(&state).map_err(|error| selection_not_admitted(refused(reason(error.reason, false))))?;
        let byte_limit = raw_allowance(&state).map_err(|error| selection_not_admitted(refused(reason(error, false))))?;
        let (generation, root) = self.registry_result(&mut state, self.inner.bridge.native_project(&args.project_id), None)
            .map_err(|error| selection_not_admitted(refused(reason(error.reason, false))))?;
        if state.images.row(&tokens.record.0).is_some() { return Err(selection_not_admitted(BridgeError::invalid())); }
        let binding = Arc::new(Binding { operation_id: tokens.record.0, project_id: args.project_id.clone(), context: args.context(),
            root, generation, selection_token: tokens.selection, byte_limit });
        if state.images.active.is_some() { return Err(selection_not_admitted(refused(ImageReason::Busy))); }
        let id = self.next_operation(&mut state).map_err(|error| selection_not_admitted(refused(reason(error.reason, false))))?;
        let owner = OriginalWork::new(id, true, Arc::downgrade(&self.inner));
        let mut slot = Slot::new(owner.clone(), Operation::ChooseImages, None, None, None); slot.images = Some(binding.clone());
        // No row is installed for a refused replacement. Conversely an
        // installed-but-failed original must retain its matching status row.
        let installed = self.install(&mut state, slot, Job::Images { app, binding: binding.clone() });
        let original_installed = state.slot.as_ref().is_some_and(|slot| Arc::ptr_eq(&slot.owner, &owner));
        if original_installed {
            state.images.active = Some(binding.initial()); self.bump(&mut state);
        }
        let start = installed.map_err(|error| {
            let error = refused(reason(error.reason, false));
            if original_installed { error } else { selection_not_admitted(error) }
        })?;
        let status = match self.metadata_images_selection_snapshot_locked(&mut state) {
            Ok(status) => status,
            Err(error) => {
                if let Some(slot) = state.slot.as_mut().filter(|slot| Arc::ptr_eq(&slot.owner, &owner)) {
                    slot.stop(edit_error_reason(&error), Instant::now()); self.bump(&mut state);
                }
                drop(state); drop(start); self.reconcile(); return Err(error);
            },
        };
        drop(state);
        if start.send(()).is_err() {
            self.metadata_images_failed(&owner, Reason::CleanupUnknown);
            return self.metadata_images_selection_status();
        }
        Ok(status)
    }
}

#[cfg(feature = "desktop-shell")]
pub(super) async fn run(document: &DocumentBinding, owner: &Arc<OriginalWork>, app: tauri::AppHandle, binding: Arc<Binding>) -> Staged {
    let paths = match crate::shell::run_owned_images_dialog(&app, owner).await {
        Ok(Some(paths)) => paths, Ok(None) => return document.metadata_images_failed(owner, Reason::UserCancelled),
        Err(reason) => return document.metadata_images_failed(owner, reason),
    };
    if let Err(reason) = document.phase(owner, Phase::Capturing) { return document.metadata_images_failed(owner, reason); }
    match child(owner, ChildJob::Images { paths, binding: binding.clone() }).await {
        Ok(ChildEnd::Images(batch)) => Staged::Images { batch, binding },
        Ok(ChildEnd::Refused(reason)) | Err(reason) => document.metadata_images_failed(owner, reason),
        _ => document.metadata_images_failed(owner, Reason::CleanupUnknown),
    }
}

#[cfg(test)]
mod tests {
    // Inert selection DATA and in-memory Document/Supervisor display checks.
    // No source open, native dialog, child or fabricated ORIGINAL join is used.
    // Native success/cancel/import remains a separate qualification obligation.
    use super::*;

    fn display_document() -> DocumentBinding {
        let document = DocumentBinding::new(Arc::new(DesktopBridge::new(
            "/never-opened-image-display-fixture".into())));
        document.inner.bridge.edits.initial_document(MAIN).unwrap();
        let mut state = document.lock();
        state.lifetime.crash_hook_installed();
        state.lifetime.started(true);
        state.lifetime.finished(true);
        drop(state);
        document
    }
    fn activity_display(document: &DocumentBinding, state: &mut DocumentState) -> wire::SelectionStatus {
        // Exercise actual Document/Supervisor activity and status publication
        // below native qualification. No native admission, child, or settled
        // Git receipt is manufactured by this in-memory regression.
        let capability = document.metadata_images_activity_capability(state,
            EditCapability { available: true, reason: EditAvailability::Available });
        document.metadata_images_selection_display_locked(state, "a".repeat(32), capability).unwrap()
    }
    fn git_observation(state: &DocumentState) -> (crate::git_read_protocol::Phase, Instant, Option<BridgeError>) {
        let Some(git_read::Entry::Original { ticket, .. }) = &state.git_read else { panic!("original missing") };
        assert!(matches!(ticket.receipt(), crate::supervisor::GitReadReceipt::Pending));
        let (end, error) = ticket.display_fixture_observation();
        (ticket.pending_phase(), end, error)
    }
    #[test]
    fn image_display_refresh_preserves_pending_git_read_context() {
        let document = display_document();
        let mut state = document.lock();
        assert!(document.inner.bridge.supervisor.can_exit());
        let idle = activity_display(&document, &mut state);
        assert_eq!(idle.capability.reason, EditAvailability::Available);
        let revision = state.revision;
        state.git_read = Some(git_read::pending_display_fixture(&document, &state));
        let before = git_observation(&state);
        assert!(!document.inner.bridge.supervisor.can_exit());
        let busy = activity_display(&document, &mut state);
        assert_eq!(busy.capability.reason, EditAvailability::OtherEditActive);
        assert!(busy.status_revision > idle.status_revision);
        assert_eq!(git_observation(&state), before, "a passive image refresh must not stop the original read");
        assert_eq!(state.revision, revision, "display revisions are not Document authority");
        let repeated = activity_display(&document, &mut state);
        assert_eq!(serde_json::to_value(repeated).unwrap(), serde_json::to_value(busy).unwrap());
        assert_eq!(git_observation(&state), before);
        let Some(git_read::Entry::Original { gate, .. }) = &state.git_read else { unreachable!() };
        assert_eq!(gate.context().revision, format!("document-{revision}"));
        let gate = gate.clone();
        drop(state);
        assert!(gate.check_current("query-1").is_err(), "fixture has no registered native source authority");
    }
    #[test]
    fn image_display_does_not_weaken_real_git_stop_or_original_finality() {
        use crate::{error::GitReadFailureOrigin, git_read_protocol::Phase as GitPhase};
        for cause in ["document-change", "document-loss", "shutdown", "explicit-cancel"] {
            let document = display_document();
            let mut state = document.lock();
            activity_display(&document, &mut state);
            state.git_read = Some(git_read::pending_display_fixture(&document, &state));
            activity_display(&document, &mut state);
            assert_eq!(git_observation(&state).0, GitPhase::Starting);
            match cause {
                "document-change" => document.bump(&mut state),
                "document-loss" => document.loss_locked(&mut state, None),
                "shutdown" => {
                    state.stopping = true;
                    invalidate_all(&mut state);
                    document.bump(&mut state);
                }
                _ => {
                    drop(state);
                    document.git_read_cancel("query-1").unwrap();
                    state = document.lock();
                }
            }
            let stopped = git_observation(&state);
            assert_eq!(stopped.0, GitPhase::Stopping);
            let error = stopped.2.as_ref().unwrap();
            assert_eq!(error.git_read_failure_provenance().unwrap().origin,
                if cause == "explicit-cancel" { GitReadFailureOrigin::ExplicitCancel } else { GitReadFailureOrigin::DocumentStop });
            for _ in 0..3 {
                activity_display(&document, &mut state);
                document.bump(&mut state);
                let after = git_observation(&state);
                assert_eq!(after, stopped, "later refresh/stop must keep the first error and endpoint");
                assert_eq!(after.2.unwrap().git_read_failure_provenance(), error.git_read_failure_provenance());
            }
            assert!(!document.inner.bridge.supervisor.can_exit());
        }
    }
    #[test]
    fn image_display_revision_tracks_complete_projection_without_document_edits() {
        let document = display_document();
        let mut state = document.lock();
        let document_revision = state.revision;
        let first = activity_display(&document, &mut state);
        let (_, binding, _) = model();
        // Bounded display data, not an admitted image selection.
        state.images.active = Some(binding.initial());
        let active = activity_display(&document, &mut state);
        assert!(active.status_revision > first.status_revision);
        state.images.active.as_mut().unwrap().reason = ImageReason::Busy;
        let changed = activity_display(&document, &mut state);
        assert!(changed.status_revision > active.status_revision);
        state.images.last = state.images.active.take();
        let last = activity_display(&document, &mut state);
        assert!(last.status_revision > changed.status_revision);
        let window = document.metadata_images_selection_display_locked(&mut state, "b".repeat(32),
            EditCapability { available: true, reason: EditAvailability::Available }).unwrap();
        assert!(window.status_revision > last.status_revision);
        assert_eq!(state.revision, document_revision);
        let retained = state.images.retained_bytes().unwrap();
        let capacity = state.images.status_bytes.capacity();
        assert!(capacity > 0 && capacity <= SELECTION_STATUS_LIMIT);
        state.images.status_bytes = Vec::new();
        assert_eq!(retained - state.images.retained_bytes().unwrap(), capacity);
    }
    #[test]
    fn image_display_revision_exhaustion_fails_closed_without_wrapping_or_finality() {
        let document = display_document();
        let mut state = document.lock();
        activity_display(&document, &mut state);
        state.git_read = Some(git_read::pending_display_fixture(&document, &state));
        state.images.status_revision = u32::MAX - 1;
        for _ in 0..2 {
            let error = document.metadata_images_selection_display_locked(&mut state, "a".repeat(32),
                EditCapability { available: false, reason: EditAvailability::OtherEditActive }).err().unwrap();
            assert_eq!(error.code, "cleanup_unknown");
            assert_eq!(state.images.status_revision, u32::MAX);
            assert_eq!(state.revision, u32::MAX);
            assert!(state.exhausted && state.unknown && state.stopping);
            assert_eq!(git_observation(&state).0, crate::git_read_protocol::Phase::Stopping);
        }
    }
    #[test]
    fn image_display_public_status_is_passive_and_keeps_native_qualification() {
        let document = display_document();
        let revision = document.lock().revision;
        let first = document.metadata_images_selection_status().unwrap();
        let next = document.metadata_images_selection_status().unwrap();
        assert_eq!(serde_json::to_value(first).unwrap(), serde_json::to_value(next).unwrap());
        assert_eq!(document.lock().revision, revision);
        // This headless test has no installed-runtime qualification.
        #[cfg(not(feature = "desktop-shell"))]
        assert!(!document.metadata_images_selection_status().unwrap().capability.available);
    }

    #[cfg(all(target_os = "macos", target_pointer_width = "64", any(target_arch = "aarch64", target_arch = "x86_64")))]
    #[test]
    fn macos_native_image_buffers_share_the_existing_quota_not_extra_payload_credit() {
        DocumentBinding::assert_installed_macos_images_control_contract();
    }

    fn model() -> (DocumentState, Arc<Binding>, Arc<OriginalWork>) {
        let mut state = super::super::tests::empty_state();
        state.lifetime.crash_hook_installed(); state.lifetime.started(true); state.lifetime.finished(true);
        let binding = Arc::new(Binding { operation_id: "a".repeat(32), project_id: "project-1".into(),
            context: wire::Context { platform: crate::metadata_text_edit_protocol::Platform::Android,
                locale: "en-US".into(), asset_type: "phoneScreenshots".into() },
            root: asset_source::RegisteredRoot { path: "/inert/project".into(),
                identity: asset_source::ProjectIdentity::Posix(asset_source::DirectoryIdentity::synthetic_evidence_identity()) },
            generation: 1, selection_token: Token("b".repeat(32)), byte_limit: wire::BATCH_LIMIT });
        let owner = OriginalWork::new(1, true, Weak::new());
        let mut slot = Slot::new(owner.clone(), Operation::ChooseImages, None, None, None);
        slot.images = Some(binding.clone()); state.slot = Some(slot); state.images.active = Some(binding.initial());
        (state, binding, owner)
    }

    #[test]
    fn image_originals_block_other_domains_but_status_cannot_create_selection_authority() {
        let (mut state, binding, owner) = model();
        assert!(Operation::ChooseImages.blocks_context() && !Operation::ChooseImages.evidence());
        assert!(pending(&state) && idle(&state).is_err() && passive_document_gate(&state).is_err());
        assert_eq!(common_document_gate(&state, true, || Ok(())).err().map(|e| e.reason), Some(Reason::Busy));
        let slot = state.slot.as_mut().unwrap();
        slot.phase = Phase::Selected; slot.settlement = Settlement::Known; slot.source = SourceState::Captured;
        slot.selection = Some(binding.selection_token.clone());
        // Claimed phases/token/body-end are not a captured batch, actual GUI
        // response, source finality or an original coordinator/child join.
        owner.ended.store(true, Ordering::SeqCst);
        assert!(!own_settled_selection(slot, &binding) && !owner.resources_settled());
        refresh(&mut state);
        let row = state.images.active.as_ref().unwrap();
        assert!(row.phase == ImagePhase::Capturing && row.settlement == ImageSettlement::Pending && row.selection_token.is_none());
        let view = serde_json::to_value(DocumentBinding::status_data(&state, false)).unwrap();
        assert_eq!(view["operation"]["operation"], "choose-images");
        for key in ["selectionToken", "assessment", "preview"] { assert!(view["operation"][key].is_null()); }
        assert!(state.records.is_empty() && state.assignments.is_empty() && state.context.is_none());
    }

    #[test]
    fn image_token_matching_is_project_scoped_and_stop_is_irreversible() {
        let (mut state, binding, owner) = model();
        state.slot.as_mut().unwrap().selection = Some(binding.selection_token.clone());
        let now = Instant::now(); owner.set_endpoint(Some(now + WORK));
        for (project, token) in [("project-2", binding.selection_token.0.as_str()), ("project-1", "wrong-token")] {
            assert!(matched_selection(&state, project, token).is_none());
            assert!(!owner.stopped() && state.slot.as_ref().unwrap().selection.as_ref() == Some(&binding.selection_token));
        }
        let (original, original_owner) = matched_selection(&state, "project-1", &binding.selection_token.0).unwrap();
        assert!(Arc::ptr_eq(&original, &binding) && Arc::ptr_eq(&original_owner, &owner));
        let slot = state.slot.as_mut().unwrap(); slot.stop(Reason::Busy, now); let cutoff = slot.cleanup_end;
        slot.stop(Reason::UserCancelled, now + WORK);
        assert_eq!(slot.cleanup_end, cutoff); assert_eq!(slot.reason, Reason::Busy);
        assert!(slot.selection.is_none() && owner.stopped());
        assert!(matched_selection(&state, "project-1", &binding.selection_token.0).is_none());
        refresh(&mut state); let row = state.images.active.as_ref().unwrap();
        assert!(row.settlement == ImageSettlement::Pending && row.selection_token.is_none());
        state.unknown = true; refresh(&mut state);
        let row = state.images.active.as_ref().unwrap();
        assert!(row.phase == ImagePhase::Unknown && row.settlement == ImageSettlement::Unknown && row.selection_token.is_none());
    }

    #[test]
    fn matching_import_preclaim_refusal_retires_only_original_token_without_claiming_cleanup() {
        for claimed in [false, true] {
            let (mut state, binding, owner) = model();
            state.slot.as_mut().unwrap().selection = Some(binding.selection_token.clone());
            let (original, original_owner) = matched_selection(&state, "project-1", &binding.selection_token.0).unwrap();
            let error = retire_matching_import_failure(&mut state, &original, &original_owner,
                claimed, BridgeError::new("busy", "Original edit admission refused."), Instant::now());
            assert_eq!(error.code, if claimed { "busy" } else { "metadata_images_import_not_admitted" });
            assert!(owner.stopped() && state.slot.as_ref().unwrap().selection.is_none());
            assert_eq!(state.slot.as_ref().unwrap().reason, Reason::Busy);
            assert!(matched_selection(&state, "project-1", &binding.selection_token.0).is_none());
            // Never turn a method-scoped no-claim fact into selected-resource
            // finality. These inert original handles never started or joined.
            assert!(!owner.resources_settled() && pending(&state));
            refresh(&mut state);
            let row = state.images.active.as_ref().unwrap();
            assert!(row.settlement == ImageSettlement::Pending && row.selection_token.is_none());
        }
    }

    #[test]
    fn matching_import_refusal_requires_original_binding_owner_and_slot_to_issue_marker() {
        for lost in 0..5 {
            let (mut state, binding, owner) = model();
            state.slot.as_mut().unwrap().selection = Some(binding.selection_token.clone());
            let (_, other_binding, other_owner) = model();
            match lost {
                0 => state.slot.as_mut().unwrap().images = Some(other_binding),
                1 => state.slot.as_mut().unwrap().owner = other_owner.clone(),
                2 => state.slot.as_mut().unwrap().images = None,
                3 => state.slot.as_mut().unwrap().operation = Operation::Prepare,
                _ => state.slot = None,
            }
            let error = retire_matching_import_failure(&mut state, &binding, &owner, false,
                BridgeError::new("busy", "Original edit admission refused."), Instant::now());
            assert_eq!(error.code, "busy");
            assert!(!owner.stopped() && !other_owner.stopped());
            if let Some(slot) = &state.slot {
                assert!(slot.selection.as_ref() == Some(&binding.selection_token) && slot.cleanup_end.is_none());
            }
        }
    }

    #[test]
    fn pending_images_cannot_be_stopped_through_credential_lock() {
        let (mut state, binding, owner) = model();
        state.slot.as_mut().unwrap().selection = Some(binding.selection_token.clone());
        for phase in [Phase::Picking, Phase::Selected, Phase::Idle, Phase::Unknown] {
            state.slot.as_mut().unwrap().phase = phase;
            for unknown in [false, true] {
                state.unknown = unknown;
                assert_eq!(credential_lock_gate(&state).err().map(|error| error.reason),
                    Some(if unknown { Reason::CleanupUnknown } else { Reason::Busy }));
                assert!(!owner.stopped() && !state.lock_pending);
                assert!(state.slot.as_ref().unwrap().selection.as_ref() == Some(&binding.selection_token));
            }
        }
        state.lifetime.invalidate();
        assert_eq!(credential_lock_gate(&state).err().map(|error| error.reason), Some(Reason::DocumentLost));
    }

    #[test]
    fn source_failure_keeps_earliest_cutoff_despite_delayed_join_or_later_close_failure() {
        let (mut state, binding, owner) = model(); let at = Instant::now();
        owner.set_endpoint(Some(at + WORK));
        state.slot.as_mut().unwrap().source = SourceState::Pending;
        // The actual callback is permitted with the source book held: it
        // writes only its original small latch/STOP, never tries to acquire
        // source/document/child/GUI again or claims a close/join happened.
        let source = owner.source.lock().unwrap();
        source_failure_at(&owner, Reason::SourceChanged, at);
        assert!(owner.stopped()); drop(source);
        // A late coordinator/body signal is not a join. Observation uses the
        // callback's original instant, not this later cancellation timestamp.
        owner.ended.store(true, Ordering::SeqCst);
        assert!(observe_failure(&mut state));
        let cutoff = Some(at + CLEANUP);
        let slot = state.slot.as_mut().unwrap();
        assert_eq!(slot.cleanup_end, cutoff); assert_eq!(slot.reason, Reason::SourceChanged);
        slot.stop(Reason::UserCancelled, at + WORK);
        assert_eq!(slot.cleanup_end, cutoff);
        assert!(!own_settled_selection(slot, &binding) && !owner.resources_settled());
        source_failure_at(&owner, Reason::CleanupUnknown, at + WORK + CLEANUP);
        assert!(observe_failure(&mut state) && state.unknown);
        assert_eq!(state.slot.as_ref().unwrap().cleanup_end, cutoff);
        assert_eq!(*owner.cleanup_end.lock().unwrap(), cutoff);
        // Repeated late results do not reset an observed latch or renew STOP.
        source_failure_at(&owner, Reason::UserCancelled, at + WORK + WORK);
        assert!(!observe_failure(&mut state));
        refresh(&mut state); let row = state.images.active.as_ref().unwrap();
        assert!(row.phase == ImagePhase::Unknown && row.settlement == ImageSettlement::Unknown && row.selection_token.is_none());
        assert!(state.slot.as_ref().unwrap().image_batch.is_none() && !owner.resources_settled());
    }

    #[test]
    fn consumed_selection_has_no_cancel_authority_and_path_data_never_grants_finality() {
        let (mut state, _binding, owner) = model();
        let slot = state.slot.as_mut().unwrap();
        slot.phase = Phase::Idle; slot.source = SourceState::Captured;
        assert!(!consumed_selection(slot));
        slot.settlement = Settlement::Known;
        // Tests the already-consumed DATA predicate, not native publication.
        // No result/token is issued; even blocked observer locks do not turn
        // the consumed row into cancellation of the active edit domain.
        let held = owner.coordinator.lock().unwrap();
        assert!(consumed_selection(slot) && !own_settled_selection(slot, slot.images.as_ref().unwrap()));
        drop(held);
        let paths = vec![PathBuf::from("/inert/public.png")];
        *owner.gui.selected_images.lock().unwrap() = Some(paths);
        assert!(!owner.resources_settled());
        let retirement = Retirement { image_paths: owner.gui.take_public_images().unwrap(), ..Retirement::default() };
        assert!(retirement.image_paths.is_some());
        assert!(owner.retain_retirement(retirement).is_ok());
        assert!(!owner.retired.load(Ordering::SeqCst) && !owner.resources_settled());
        assert!(owner.release_retirement());
        assert!(owner.retired.load(Ordering::SeqCst) && owner.gui.take_public_images().unwrap().is_none());
        assert!(!owner.resources_settled()); // Real originals still never ran/joined.
    }
}
