// Closed display contracts for the Google Play dashboard. These records are a
// presentation projection of one native `play_dashboard` response. They are
// not live Store state, an edit session, a credential, or release approval.
export const PLAY_AUTH_MODES = ['adc', 'vault'] as const;
export type PlayAuthMode = typeof PLAY_AUTH_MODES[number];

export const PLAY_ACTIONS = ['snapshot', 'prepareReply', 'submitReply'] as const;
export type PlayAction = typeof PLAY_ACTIONS[number];

export const PLAY_RELEASE_STATUSES = ['completed', 'draft', 'halted', 'in-progress', 'in-review', 'paused', 'unknown'] as const;
export type PlayReleaseStatus = typeof PLAY_RELEASE_STATUSES[number];

export const PLAY_REVIEW_REPLY_STATES = ['replied', 'pending', 'unknown'] as const;
export type PlayReviewReplyState = typeof PLAY_REVIEW_REPLY_STATES[number];

export type PlaySeverity = 'info' | 'warning' | 'critical';
export type PlayVitalState = 'ok' | 'warning' | 'critical' | 'unknown';
export type PlayConsoleArea = 'overview' | 'tracks' | 'listings' | 'reviews' | 'vitals' | 'monetization' | 'testers';

// The exact native request body. Optional fields are present only for the
// action that uses them; `confirmed` and `editConsent` are never implied.
export interface PlayDashboardRequest {
  action: PlayAction;
  packageName: string;
  authMode: PlayAuthMode;
  reviewId?: string;
  text?: string;
  confirmed?: boolean;
  editConsent?: boolean;
}

export interface PlayFailure {
  code: string;
  message: string;
  retryable: boolean;
}

export interface PlayAppDetails {
  packageName: string;
  available: boolean;
  error: PlayFailure | null;
  title: string;
  developerName: string;
  developerEmail: string;
  developerPhone: string;
  developerWebsite: string;
  defaultLanguage: string;
  category: string;
  status: string | null;
  iconUrl: string | null;
  websiteUrl: string | null;
  privacyPolicyUrl: string | null;
}

export interface PlayConsoleLinks {
  base: string | null;
  app: string | null;
  reviews: string | null;
  releases: string | null;
  statistics: string | null;
  note: string | null;
}

export interface PlayCapabilityEntry {
  id: string;
  area: string;
  supported: boolean;
  reason: string;
  consoleUrl: string | null;
}

export interface PlayTemporaryEditState {
  created: boolean;
  deleted: boolean;
  cleanupError: PlayFailure | null;
}

export interface PlayReleaseNote {
  language: string;
  text: string;
}

export interface PlayRelease {
  name: string;
  versionCodes: number[];
  status: PlayReleaseStatus;
  /** A fraction between 0 and 1, or null when Play did not report a rollout. */
  userFraction: number | null;
  inAppUpdatePriority: number | null;
  releaseNotes: PlayReleaseNote[];
  countryTargeting: string[];
  includeRestOfWorld: boolean | null;
  haltedReason: string | null;
}

export interface PlayTrack {
  track: string;
  title: string;
  releases: PlayRelease[];
}

export interface PlayCountryAvailability {
  track: string;
  countries: string[];
  restOfWorld: boolean | null;
  syncWithProduction: boolean | null;
}

export interface PlayArtifact {
  versionCode: number;
  versionName: string | null;
  sizeBytes: number | null;
  sha1: string | null;
  sha256: string | null;
  status: string;
}

export interface PlayListing {
  language: string;
  title: string;
  shortDescription: string;
  fullDescription: string;
  video: string | null;
}

export interface PlayImageGroup {
  language: string;
  imageType: string;
  urls: string[];
}

export interface PlayTesterGroup {
  track: string;
  googleGroups: string[];
  emailAddresses: string[];
}

export interface PlayReviewReply {
  text: string;
  updatedAt: string | null;
  state: PlayReviewReplyState;
}

export interface PlayReview {
  reviewId: string;
  authorName: string;
  /** 1-5 when Play reported a valid star rating, otherwise null. */
  rating: number | null;
  text: string;
  language: string;
  device: string | null;
  appVersionCode: number | null;
  appVersionName: string | null;
  submittedAt: string | null;
  updatedAt: string | null;
  reply: PlayReviewReply | null;
}

export interface PlayRatingCounts {
  1: number;
  2: number;
  3: number;
  4: number;
  5: number;
}

export interface PlayReviewSummary {
  available: boolean;
  error: PlayFailure | null;
  total: number;
  answered: number;
  unanswered: number;
  averageRating: number | null;
  ratingCounts: PlayRatingCounts;
}

export interface PlayProduct {
  productId: string;
  title: string;
  status: string;
  price: string | null;
  currency: string | null;
  purchaseType: string | null;
}

export interface PlaySubscription {
  productId: string;
  title: string;
  status: string;
  basePlans: string[];
}

export interface PlayVitalMetric {
  key: string;
  label: string;
  value: number | null;
  unit: string;
  state: PlayVitalState;
}

export interface PlayVitals {
  period: string | null;
  metrics: PlayVitalMetric[];
}

export interface PlayIssue {
  id: string;
  kind: 'anomaly' | 'error' | 'warning';
  title: string;
  description: string;
  severity: PlaySeverity;
  status: string;
  detectedAt: string | null;
}

export interface PlayCapabilities {
  snapshot: boolean;
  prepareReply: boolean;
  submitReply: boolean;
  replyRequiresEditConsent: boolean;
  consoleLinks: boolean;
  consoleLinksData: PlayConsoleLinks | null;
  authModes: PlayAuthMode[];
  entries: PlayCapabilityEntry[];
  runtimePartial: boolean;
  temporaryEdit: PlayTemporaryEditState;
  commitUsed: boolean;
  cleanup: string | null;
}

export interface PlayDashboardSnapshot {
  packageName: string;
  details: PlayAppDetails;
  tracks: PlayTrack[];
  bundles: PlayArtifact[];
  apks: PlayArtifact[];
  listings: PlayListing[];
  images: PlayImageGroup[];
  countries: PlayCountryAvailability[];
  testers: PlayTesterGroup[];
  reviews: PlayReview[];
  reviewSummary: PlayReviewSummary;
  products: PlayProduct[];
  subscriptions: PlaySubscription[];
  vitals: PlayVitals;
  anomalies: PlayIssue[];
  errorIssues: PlayIssue[];
  warnings: string[];
  capabilities: PlayCapabilities;
}

export interface PlayReplyResult {
  action: 'prepareReply' | 'submitReply';
  reviewId: string;
  text: string;
  prepared: boolean;
  submitted: boolean;
  editRisk: 'temporary-edit' | 'none' | 'unknown';
  warnings: string[];
  review: PlayReview | null;
  reply: PlayReviewReply | null;
}

export interface PlayPackageConfig {
  packageName: string;
  authMode: PlayAuthMode;
  label?: string;
}

export interface PlayAccount {
  id: string;
  label: string;
}

export interface PlayConfigurationIssue {
  packageName: string;
  message: string;
}

export interface PlayPackageView {
  packageName: string;
  authMode: PlayAuthMode;
  label: string;
  snapshot: PlayDashboardSnapshot | null;
  fetchedAt: number | null;
  loading: boolean;
  stale: boolean;
  error: PlayFailure | null;
}

export type PlayReplyPhase = 'idle' | 'editing' | 'preparing' | 'review' | 'submitting' | 'submitted';

export interface PlayReplyView {
  packageName: string;
  reviewId: string;
  authorName: string;
  rating: number | null;
  originalText: string;
  draftText: string;
  preparedText: string | null;
  phase: PlayReplyPhase;
  acknowledged: boolean;
  editRisk: 'temporary-edit' | 'none' | 'unknown';
  warnings: string[];
  error: PlayFailure | null;
  result: PlayReplyResult | null;
}

export interface PlayDashboardView {
  account: PlayAccount;
  packages: PlayPackageView[];
  selectedPackageName: string | null;
  configurationIssues: PlayConfigurationIssue[];
  readEditConsent: boolean;
  loading: boolean;
  refreshing: boolean;
  reply: PlayReplyView | null;
}

export interface PlayRefreshResult {
  packageName: string;
  fromCache: boolean;
  snapshot: PlayDashboardSnapshot | null;
  error: PlayFailure | null;
}

export type PlayInvoke = (command: 'play_dashboard', args: { request: PlayDashboardRequest }) => Promise<unknown>;

export type PlayReviewFilterReply = 'all' | 'unanswered' | 'replied';
export interface PlayReviewFilters {
  rating: 'all' | 1 | 2 | 3 | 4 | 5;
  reply: PlayReviewFilterReply;
  search: string;
}

export const DEFAULT_PLAY_REVIEW_FILTERS: PlayReviewFilters = Object.freeze({
  rating: 'all',
  reply: 'all',
  search: '',
});

export interface PlayNavigationTarget {
  page: 'details' | 'build' | 'listing' | 'accounts';
  packageName: string;
  language?: string;
}
