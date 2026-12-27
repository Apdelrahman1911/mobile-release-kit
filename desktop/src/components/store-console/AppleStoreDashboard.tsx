import {
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
} from 'react';
import type { KeyboardEvent, ReactNode, RefObject } from 'react';
import { AscController } from '../../storeConsole/ascController.ts';
import type {
  AscArgs,
  AscControllerOptions,
  AscItem,
  AscOperation,
  AscPreparedAction,
  AscResource,
  AscViewState,
} from '../../storeConsole/ascTypes.ts';
import { ASC_TAB_LABELS, ASC_TABS } from '../../storeConsole/ascTypes.ts';
import {
  ascCacheKey,
  ascConsoleLinks,
  ascPublicAppStoreUrl,
  normalizeAscArgs,
  safeAscUrl,
  ASC_MAX_BODY_LENGTH,
} from '../../storeConsole/ascProtocol.ts';
import {
  DEFAULT_ASC_REVIEW_FILTERS,
  appBundleId,
  appIconUrl,
  appMonogram,
  appName,
  appPlatform,
  appSku,
  availableTerritoryCodes,
  availabilityCoverage,
  buildBetaDetail,
  buildBetaReview,
  buildLabel,
  buildNotes,
  buildNotesCount,
  buildWarnings,
  detailFields,
  filterAndSortReviews,
  findById,
  formatDate,
  formatDateTime,
  formatNumber,
  formatPlatform,
  groupLabel,
  humanizeField,
  humanizeState,
  itemBoolean,
  itemNumber,
  itemText,
  mediaImages,
  mediaPreviews,
  metricRows,
  portfolioStatus,
  portfolioVersion,
  priceRows,
  pricingCoverage,
  reviewAnswered,
  reviewAuthor,
  reviewBody,
  reviewCreatedAt,
  reviewDistribution,
  reviewRating,
  reviewResponseBody,
  reviewResponseId,
  reviewStatistics,
  reviewTerritory,
  reviewTitle,
  safeLink,
  safeLinks,
  statusTone,
  stringList,
  summarizeValue,
  territoryRows,
  testerLabel,
  truncateText,
  versionLabel,
  versionState,
} from './appleStoreDashboardHelpers.ts';
import type {
  AscReviewFilters,
  AscReviewRating,
  AscReviewSort,
  AscReviewStatus,
  AscTone,
} from './appleStoreDashboardHelpers.ts';
import { Icon } from '../Icon.tsx';
import './AppleStoreDashboard.css';

export interface AppleStoreDashboardProps {
  readonly controller?: AscController;
  readonly controllerOptions?: AscControllerOptions;
  readonly className?: string;
}

function useDashboardStore(controller: AscController | undefined, options: AscControllerOptions | undefined): {
  readonly store: AscController;
  readonly owned: boolean;
} {
  const [ownedStore] = useState(() => new AscController(options));
  const store = controller ?? ownedStore;
  useEffect(() => {
    if (controller) return undefined;
    return () => ownedStore.dispose();
  }, [controller, ownedStore]);
  return { store, owned: !controller };
}

function useEnsure(store: AscController, operation: AscOperation, args: AscArgs, enabled = true): void {
  const normalized = normalizeAscArgs(operation, args);
  const key = normalized ? ascCacheKey(operation, normalized) : '';
  const status = useSyncExternalStore(
    store.subscribe,
    () => store.resource(operation, normalized ?? {}).status,
    () => store.resource(operation, normalized ?? {}).status,
  );
  useEffect(() => {
    if (!enabled || !normalized) return;
    void store.ensure(operation, normalized);
  }, [store, operation, key, enabled]);
  useEffect(() => {
    if (!enabled || !normalized || status !== 'idle') return;
    void store.ensure(operation, normalized);
  }, [store, operation, key, enabled, status]);
}

function Skeleton({ rows = 3 }: { readonly rows?: number }): ReactNode {
  return (
    <div className="asc-skeleton" aria-busy="true">
      <span className="asc-sr-only" role="status">Loading App Store Connect data…</span>
      {Array.from({ length: rows }, (_, index) => (
        <span className="asc-skeleton__row" aria-hidden="true" key={index} />
      ))}
    </div>
  );
}

function EmptyState({ title, detail }: { readonly title: string; readonly detail: string }): ReactNode {
  return (
    <div className="asc-empty" role="status">
      <strong>{title}</strong>
      <span>{detail}</span>
    </div>
  );
}

function ErrorState({ error, onRetry }: {
  readonly error: NonNullable<AscResource['error']>;
  readonly onRetry?: () => void;
}): ReactNode {
  return (
    <div className="asc-error" role="alert">
      <div>
        <strong>Could not read this section</strong>
        <span>{error.message}</span>
        <code className="technical-only">{error.code}</code>
        {error.retryAfter !== undefined && <span>Try again in about {error.retryAfter} seconds.</span>}
      </div>
      {onRetry && <button type="button" className="asc-button asc-button--secondary" onClick={onRetry}>Retry</button>}
    </div>
  );
}

function ResourceBlock({ resource, store, emptyTitle, emptyDetail, skeletonRows = 3, children }: {
  readonly resource: AscResource;
  readonly store: AscController;
  readonly emptyTitle: string;
  readonly emptyDetail: string;
  readonly skeletonRows?: number;
  readonly children: (items: readonly AscItem[]) => ReactNode;
}): ReactNode {
  const retry = () => { void store.refresh(resource.operation, resource.args); };
  if (resource.status === 'idle' || resource.status === 'loading') return <Skeleton rows={skeletonRows} />;
  if (resource.status === 'error') {
    return (
      <div>
        <ErrorState error={resource.error ?? {
          code: 'unknown-error',
          message: 'No further detail was returned.',
        }} onRetry={retry} />
        {resource.items.length > 0 && <div className="asc-stale-data"><p>Showing the last successful update.</p>{children(resource.items)}</div>}
      </div>
    );
  }
  if (resource.status === 'empty' || resource.items.length === 0) {
    return <EmptyState title={emptyTitle} detail={emptyDetail} />;
  }
  return (
    <div aria-busy={resource.status === 'refreshing'}>
      {resource.status === 'refreshing' && <p className="asc-refreshing" role="status">Refreshing…</p>}
      {children(resource.items)}
      {resource.hasMore && <p className="asc-note">Showing the first page of results. Open App Store Connect for the complete list.</p>}
    </div>
  );
}

function FieldValue({ field, value }: { readonly field: string; readonly value: AscItem[string] }): ReactNode {
  if (value === null || value === undefined) return <>—</>;
  if (typeof value === 'boolean') return <>{value ? 'Yes' : 'No'}</>;
  if (typeof value === 'number') return <>{formatNumber(value)}</>;
  if (typeof value !== 'string') {
    const summary = summarizeValue(value);
    return <details className="asc-nested-value">
      <summary>{Array.isArray(value) ? `${value.length} ${value.length === 1 ? 'item' : 'items'}` : 'View fields'}</summary>
      <span title={summary}>{truncateText(summary, 360)}</span>
    </details>;
  }
  const safe = safeAscUrl(value);
  if (safe) {
    return <a href={safe} target="_blank" rel="noreferrer noopener">{truncateText(value, 100)}</a>;
  }
  if (/(date|at)$/iu.test(field) && Number.isFinite(Date.parse(value))) return <>{formatDateTime(value)}</>;
  if (['appStoreState', 'primaryCategory', 'secondaryCategory', 'appStoreAgeRating'].includes(field)) return <span title={value}>{humanizeState(value)}</span>;
  const shown = truncateText(value);
  return <span title={value.length > 420 ? value : undefined}>{shown}</span>;
}

function DetailList({ item, omit, hideEmpty = false }: { readonly item: AscItem; readonly omit?: readonly string[]; readonly hideEmpty?: boolean }): ReactNode {
  const rows = detailFields(item, omit);
  if (rows.length === 0) return hideEmpty ? null : <p className="asc-note">No additional fields were returned.</p>;
  return (
    <dl className="asc-detail-list">
      {rows.map((row) => (
        <div key={row.key}>
          <dt>{row.label}</dt>
          <dd><FieldValue field={row.key} value={row.value} /></dd>
        </div>
      ))}
    </dl>
  );
}

function Badge({ value, tone }: { readonly value: string; readonly tone?: AscTone }): ReactNode {
  return <span className={`asc-badge asc-badge--${tone ?? statusTone(value)}`}>{humanizeState(value)}</span>;
}

function SectionTitle({ title, detail, action }: {
  readonly title: string;
  readonly detail?: string;
  readonly action?: ReactNode;
}): ReactNode {
  return (
    <div className="asc-section-title">
      <div>
        <h2>{title}</h2>
        {detail && <p>{detail}</p>}
      </div>
      {action}
    </div>
  );
}

function Stat({ label, value, detail }: {
  readonly label: string;
  readonly value: ReactNode;
  readonly detail?: ReactNode;
}): ReactNode {
  return (
    <div className="asc-stat">
      <span>{label}</span>
      <strong>{value}</strong>
      {detail && <small>{detail}</small>}
    </div>
  );
}

function AvailabilityDetail({ item }: { readonly item: AscItem }): ReactNode {
  const coverage = availabilityCoverage(item);
  const codes = availableTerritoryCodes(item);
  const rows = territoryRows(item);
  return (
    <div className="asc-stack">
      <div className="asc-stat-grid">
        <Stat label="Available territories" value={formatNumber(coverage.available)}
          detail={`of ${formatNumber(coverage.total)} returned`} />
        <Stat label="New territories" value={coverage.newTerritories === null ? '—' : coverage.newTerritories ? 'Yes' : 'No'} />
      </div>
      {codes.length > 0 && (
        <div className="asc-chip-list" aria-label="Available territory codes">
          {codes.map((code) => <span className="asc-chip" key={code}><strong>{code}</strong></span>)}
        </div>
      )}
      {rows.length > 0 && (
        <ul className="asc-link-list" aria-label="Territory availability rows">
          {rows.map((row, index) => (
            <li key={`${row.code}-${index}`}>
              <strong>{row.code}</strong>
              <span>{row.available === null ? 'Availability not returned' : row.available ? 'Available' : 'Not available'}
                {row.releaseDate ? ` · ${formatDate(row.releaseDate)}` : ''}</span>
            </li>
          ))}
        </ul>
      )}
      <DetailList item={item} omit={['id', 'appId']} />
    </div>
  );
}

function PricingDetail({ item }: { readonly item: AscItem }): ReactNode {
  const coverage = pricingCoverage(item);
  const rows = priceRows(item);
  return (
    <div className="asc-stack">
      <div className="asc-stat-grid">
        <Stat label="Base territory" value={coverage.baseTerritory || '—'} detail={coverage.currency || undefined} />
        <Stat label="Prices returned" value={formatNumber(coverage.priceCount)}
          detail={`${formatNumber(coverage.pricePointCount)} price points`} />
        <Stat label="Customer price" value={coverage.customerPrice || '—'} />
      </div>
      {rows.length > 0 && (
        <ul className="asc-link-list" aria-label="Observed price rows">
          {rows.map((row) => (
            <li key={row.id}>
              <strong>{row.territoryCode || 'All territories'}{row.customerPrice ? ` · ${row.customerPrice}` : ''}</strong>
              <span>{[row.startDate, row.endDate].filter(Boolean).join(' → ') || 'No date window'}
                {row.pricePointId ? ` · Point ${row.pricePointId}` : ''}</span>
            </li>
          ))}
        </ul>
      )}
      <DetailList item={item} omit={['id', 'appId']} />
    </div>
  );
}

function BuildSignals({ build }: { readonly build: AscItem }): ReactNode {
  const warnings = buildWarnings(build);
  const review = buildBetaReview(build);
  const detail = buildBetaDetail(build);
  const notes = buildNotes(build);
  const noteCount = buildNotesCount(build);
  return (
    <div className="asc-two-col">
      <section className="asc-panel">
        <SectionTitle title={`Actionable warnings · ${formatNumber(warnings.length)}`}
          detail="Derived from visible processing, expiry and beta state." />
        {warnings.length === 0
          ? <EmptyState title="No actionable warnings" detail="Apple returned no visible warning for this build." />
          : (
            <ul className="asc-diagnostics" aria-label="Build warnings">
              {warnings.map((warning, index) => (
                <li key={`${warning.code}-${index}`}>
                  <Badge value={warning.code} />
                  <div>
                    <code className="technical-only">{warning.code}</code>
                    <p>{warning.message}</p>
                  </div>
                </li>
              ))}
            </ul>
          )}
      </section>
      <section className="asc-panel">
        <SectionTitle title="Beta review and notes"
          detail={`${formatNumber(notes.length)} of ${formatNumber(noteCount)} localization notes returned`} />
        <dl className="asc-detail-list">
          <div><dt>Review state</dt><dd>{review?.state ? <Badge value={review.state} /> : '—'}</dd></div>
          <div><dt>Submitted</dt><dd>{review?.submittedDate ? formatDateTime(review.submittedDate) : '—'}</dd></div>
          <div><dt>Internal state</dt><dd>{detail?.internalState ? <>{humanizeState(detail.internalState)}<code className="technical-only"> {detail.internalState}</code></> : '—'}</dd></div>
          <div><dt>External state</dt><dd>{detail?.externalState ? <>{humanizeState(detail.externalState)}<code className="technical-only"> {detail.externalState}</code></> : '—'}</dd></div>
        </dl>
        {notes.length === 0
          ? <p className="asc-note">No localized “What’s New” notes were returned.</p>
          : (
            <ul className="asc-link-list" aria-label="Beta build localization notes">
              {notes.map((note, index) => (
                <li key={`${note.locale}-${index}`}>
                  <strong>{note.locale}</strong>
                  <span>{note.whatsNew}</span>
                </li>
              ))}
            </ul>
          )}
      </section>
    </div>
  );
}

function DashboardHeader({ store, state, app, versions }: {
  readonly store: AscController;
  readonly state: AscViewState;
  readonly app: AscItem | null;
  readonly versions: readonly AscItem[];
}): ReactNode {
  const selectId = useId();
  const apps = state.apps;
  const icon = appIconUrl(app);
  const version = portfolioVersion(app, versions);
  const status = portfolioStatus(app, versions);
  const current = app ? app.id : '';
  return (
    <header className="asc-hero">
      <div className="asc-hero__copy">
        <p className="asc-eyebrow">App Store Connect</p>
        <h2>{app ? appName(app) : 'App Store Connect'}</h2>
        <p>Choose an app to see its versions and customer reviews.</p>
      </div>
      <div className="asc-portfolio">
        <div className="asc-portfolio__identity">
          {icon
            ? <img className="asc-app-icon" src={icon} alt="" width="48" height="48" loading="lazy" />
            : <span className="asc-app-icon asc-app-icon--monogram" aria-hidden="true">{appMonogram(app)}</span>}
          <div className="asc-portfolio__select">
            <label htmlFor={selectId}>Portfolio app</label>
            <select id={selectId} value={current} disabled={apps.status === 'loading'}
              onChange={(event) => store.selectApp(event.target.value || null)}>
              <option value="">{apps.status === 'loading' ? 'Loading apps…' : 'Choose an app'}</option>
              {apps.items.map((item) => (
                <option key={item.id} value={item.id}>{appName(item)}{appBundleId(item) ? ` · ${appBundleId(item)}` : ''}</option>
              ))}
            </select>
          </div>
        </div>
        <div className="asc-portfolio__meta">
          <span className="asc-meta-chip"><span>Version</span><strong>{version}</strong></span>
          <span className="asc-meta-chip"><span>Status</span><Badge value={status} tone={!app ? 'neutral' : undefined} /></span>
        </div>
        {appBundleId(app) && <p className="asc-portfolio__bundle technical-only">{appBundleId(app)}{appSku(app) ? ` · SKU ${appSku(app)}` : ''}</p>}
        {state.selectedAppId && apps.status === 'error' && <p className="asc-inline-error" role="alert">{apps.error?.message}</p>}
      </div>
      <div className="asc-hero__actions">
        <button type="button" className="asc-button asc-button--primary"
          disabled={apps.status === 'loading' || apps.status === 'refreshing'}
          onClick={() => { void store.refresh('apps'); }}>Refresh apps</button>
        {state.selectedAppId && (
          <button type="button" className="asc-button asc-button--quiet"
            onClick={() => store.selectApp(null)}>Clear selection</button>
        )}
      </div>
    </header>
  );
}

function OverviewTab({ store, appId, app }: {
  readonly store: AscController;
  readonly appId: string;
  readonly app: AscItem | null;
}): ReactNode {
  useEnsure(store, 'appInfos', { appId });
  useEnsure(store, 'availability', { appId });
  useEnsure(store, 'pricing', { appId });
  const infos = store.resource('appInfos', { appId });
  const availability = store.resource('availability', { appId });
  const pricing = store.resource('pricing', { appId });
  const info = infos.items[0] ?? app;
  return (
    <div className="asc-stack">
      <div className="asc-stat-grid technical-only">
        <Stat label="App" value={appName(app)} detail={appBundleId(app) || undefined} />
        <Stat label="Version" value={portfolioVersion(app, [])} detail={appSku(app) ? `SKU ${appSku(app)}` : undefined} />
        <Stat label="Platform" value={appPlatform(app) || 'iOS'} detail="Apple platform metadata" />
        <Stat label="App ID" value={app?.id ?? appId} detail="String identifier" />
      </div>
      <section className="asc-panel">
        <SectionTitle title="App information" detail="Localized listing facts returned by App Store Connect." />
        <ResourceBlock resource={infos} store={store} emptyTitle="No app information returned"
          emptyDetail="Apple returned no app-info rows for this app.">
          {(items) => <DetailList item={items[0]!} />}
        </ResourceBlock>
      </section>
      <div className="asc-two-col">
        <section className="asc-panel">
          <SectionTitle title="Availability" detail="Territories and new-storefront availability." />
          <ResourceBlock resource={availability} store={store} emptyTitle="No availability rows"
            emptyDetail="Availability was not returned for this app.">
            {(items) => <AvailabilityDetail item={items[0]!} />}
          </ResourceBlock>
        </section>
        <section className="asc-panel">
          <SectionTitle title="Pricing" detail="Observed price point and proceeds information." />
          <ResourceBlock resource={pricing} store={store} emptyTitle="No pricing rows"
            emptyDetail="Pricing was not returned for this app.">
            {(items) => <PricingDetail item={items[0]!} />}
          </ResourceBlock>
        </section>
      </div>
      <section className="asc-panel technical-only">
        <SectionTitle title="Returned app fields" detail="Flat Apple camelCase values without nested resource graphs." />
        {info ? <DetailList item={info} /> : <EmptyState title="No app selected" detail="Choose an app from the portfolio selector." />}
      </section>
    </div>
  );
}

function VersionList({ items, selectedId, onSelect }: {
  readonly items: readonly AscItem[];
  readonly selectedId: string;
  readonly onSelect: (id: string) => void;
}): ReactNode {
  return (
    <ul className="asc-list" aria-label="App versions">
      {items.map((item) => (
        <li key={item.id}>
          <button type="button" className={`asc-list-item${item.id === selectedId ? ' is-selected' : ''}`}
            aria-pressed={item.id === selectedId} onClick={() => onSelect(item.id)}>
            <span>
              <strong>{versionLabel(item)}</strong>
              <small>{formatPlatform(itemText(item, 'platform')) || itemText(item, 'releaseType') || `ID ${item.id}`}</small>
            </span>
            {versionState(item) && <Badge value={versionState(item)} />}
          </button>
        </li>
      ))}
    </ul>
  );
}

function VersionsTab({ store, appId }: {
  readonly store: AscController;
  readonly appId: string;
}): ReactNode {
  useEnsure(store, 'versions', { appId });
  const versions = store.resource('versions', { appId });
  const [versionChoice, setVersionChoice] = useState('');
  const currentVersionId = versions.items.some((item) => item.id === versionChoice)
    ? versionChoice
    : versions.items[0]?.id ?? '';
  useEffect(() => {
    if (currentVersionId && currentVersionId !== versionChoice) setVersionChoice(currentVersionId);
  }, [currentVersionId, versionChoice]);
  useEnsure(store, 'localizations', { versionId: currentVersionId }, currentVersionId !== '');
  const localizations = store.resource('localizations', { versionId: currentVersionId });
  const [localizationChoice, setLocalizationChoice] = useState('');
  const currentLocalizationId = localizations.items.some((item) => item.id === localizationChoice)
    ? localizationChoice
    : localizations.items[0]?.id ?? '';
  useEffect(() => {
    if (currentLocalizationId && currentLocalizationId !== localizationChoice) setLocalizationChoice(currentLocalizationId);
  }, [currentLocalizationId, localizationChoice]);
  useEnsure(store, 'screenshots', { localizationId: currentLocalizationId }, currentLocalizationId !== '');
  useEnsure(store, 'previews', { localizationId: currentLocalizationId }, currentLocalizationId !== '');
  const screenshots = store.resource('screenshots', { localizationId: currentLocalizationId });
  const previews = store.resource('previews', { localizationId: currentLocalizationId });
  const version = findById(versions.items, currentVersionId);
  const localization = findById(localizations.items, currentLocalizationId);

  return (
    <div className="asc-stack">
      <section className="asc-panel">
        <SectionTitle title="Versions" detail="Select a version to inspect its localizations, screenshots and previews." />
        <ResourceBlock resource={versions} store={store} emptyTitle="No versions returned"
          emptyDetail="Apple did not return an App Store version for this app.">
          {(items) => <VersionList items={items} selectedId={currentVersionId} onSelect={setVersionChoice} />}
        </ResourceBlock>
      </section>
      {version && (
        <section className="asc-panel">
          <SectionTitle title={`Version ${versionLabel(version)}`} detail={`Version ID ${version.id}`} />
          <DetailList item={version} />
        </section>
      )}
      <section className="asc-panel">
        <SectionTitle title="Localizations" detail="Metadata attached to the selected version." />
        {currentVersionId
          ? <ResourceBlock resource={localizations} store={store} emptyTitle="No localizations"
              emptyDetail="Apple did not return localizations for this version.">
              {(items) => (
                <div className="asc-localization-grid">
                  {items.map((item) => (
                    <button type="button" key={item.id}
                      className={`asc-localization${item.id === currentLocalizationId ? ' is-selected' : ''}`}
                      aria-pressed={item.id === currentLocalizationId}
                      onClick={() => setLocalizationChoice(item.id)}>
                      <span className="asc-locale">{itemText(item, 'locale', 'language', 'languageCode') || item.id}</span>
                      <strong>{itemText(item, 'name', 'appName') || 'Localized listing'}</strong>
                      <small>{itemText(item, 'subtitle') || 'No subtitle'}</small>
                    </button>
                  ))}
                </div>
              )}
            </ResourceBlock>
          : <EmptyState title="Select a version" detail="Localizations load after Apple returns a version." />}
      </section>
      {localization && (
        <section className="asc-panel">
          <SectionTitle title={`Localization · ${itemText(localization, 'locale', 'language') || localization.id}`}
            detail="Promotional text, description and keyword metadata." />
          <DetailList item={localization} omit={['id']} />
        </section>
      )}
      <div className="asc-two-col">
        <section className="asc-panel">
          <SectionTitle title="Screenshots" detail="Only HTTPS Apple image URLs are rendered." />
          {currentLocalizationId
            ? <ResourceBlock resource={screenshots} store={store} emptyTitle="No screenshots"
                emptyDetail="Apple returned no screenshots for this localization.">
                {(items) => (
                  <ul className="asc-media-grid">
                    {items.flatMap((item) => {
                      const setLabel = itemText(item, 'screenshotDisplayType', 'deviceType', 'displayType', 'slot') ||
                        `Screenshot set ${item.id}`;
                      const images = mediaImages(item);
                      const declared = itemNumber(item, 'appScreenshotsCount');
                      const count = declared === null ? images.length : Math.max(declared, images.length);
                      if (images.length === 0) {
                        return [(
                          <li key={item.id}>
                            <span>{setLabel} · {formatNumber(count)} images</span>
                            <span>No safe image URL returned.</span>
                          </li>
                        )];
                      }
                      return images.map((image, index) => (
                        <li key={`${item.id}:${image.id}:${index}`}>
                          <img src={image.url} alt={`${setLabel} · ${image.label}`} loading="lazy" />
                          <span>{setLabel} · {image.label}
                            {count > images.length ? ` (${formatNumber(images.length)} of ${formatNumber(count)})` : ''}</span>
                          <a href={image.url} target="_blank" rel="noreferrer noopener">Open image</a>
                        </li>
                      ));
                    })}
                  </ul>
                )}
              </ResourceBlock>
            : <EmptyState title="Select a localization" detail="Screenshots load after a localization is selected." />}
        </section>
        <section className="asc-panel">
          <SectionTitle title="App previews" detail="Video preview links from the selected localization." />
          {currentLocalizationId
            ? <ResourceBlock resource={previews} store={store} emptyTitle="No previews"
                emptyDetail="Apple returned no app previews for this localization.">
                {(items) => (
                  <ul className="asc-link-list">
                    {items.flatMap((item) => {
                      const setLabel = itemText(item, 'previewType', 'deviceType', 'displayType') ||
                        `Preview set ${item.id}`;
                      const previews = mediaPreviews(item);
                      const declared = itemNumber(item, 'appPreviewsCount');
                      const count = declared === null ? previews.length : Math.max(declared, previews.length);
                      if (previews.length === 0) {
                        return [(
                          <li key={item.id}>
                            <strong>{setLabel}</strong>
                            <span>No safe preview URL returned.</span>
                          </li>
                        )];
                      }
                      return previews.map((preview, index) => (
                        <li key={`${item.id}:${preview.id}:${index}`}>
                          <strong>{setLabel}</strong>
                          <span>{preview.label}
                            {count > previews.length ? ` (${formatNumber(previews.length)} of ${formatNumber(count)})` : ''}</span>
                          <a href={preview.url} target="_blank" rel="noreferrer noopener">Open preview</a>
                        </li>
                      ));
                    })}
                  </ul>
                )}
              </ResourceBlock>
            : <EmptyState title="Select a localization" detail="Previews load after a localization is selected." />}
        </section>
      </div>
      {!localizations.items.length && localizations.status !== 'loading' && !currentVersionId && (
        <EmptyState title="Select a version" detail="Choose a version to load localizations." />
      )}
    </div>
  );
}

function BuildsTab({ store, appId }: {
  readonly store: AscController;
  readonly appId: string;
}): ReactNode {
  useEnsure(store, 'builds', { appId });
  useEnsure(store, 'betaGroups', { appId });
  const builds = store.resource('builds', { appId });
  const groups = store.resource('betaGroups', { appId });
  const [buildChoice, setBuildChoice] = useState('');
  const currentBuildId = builds.items.some((item) => item.id === buildChoice) ? buildChoice : builds.items[0]?.id ?? '';
  const [groupChoice, setGroupChoice] = useState('');
  const currentGroupId = groups.items.some((item) => item.id === groupChoice) ? groupChoice : groups.items[0]?.id ?? '';
  useEffect(() => { if (currentBuildId && currentBuildId !== buildChoice) setBuildChoice(currentBuildId); }, [currentBuildId, buildChoice]);
  useEffect(() => { if (currentGroupId && currentGroupId !== groupChoice) setGroupChoice(currentGroupId); }, [currentGroupId, groupChoice]);
  useEnsure(store, 'testers', { groupId: currentGroupId }, currentGroupId !== '');
  const testers = store.resource('testers', { groupId: currentGroupId });
  const build = findById(builds.items, currentBuildId);
  const group = findById(groups.items, currentGroupId);

  return (
    <div className="asc-stack">
      <section className="asc-panel">
        <SectionTitle title="Builds" detail="Uploaded builds and their processing state." />
        <ResourceBlock resource={builds} store={store} emptyTitle="No builds returned"
          emptyDetail="Apple did not return a build for this app.">
          {(items) => (
            <ul className="asc-list" aria-label="Builds">
              {items.map((item) => (
                <li key={item.id}>
                  <button type="button" className={`asc-list-item${item.id === currentBuildId ? ' is-selected' : ''}`}
                    aria-pressed={item.id === currentBuildId} onClick={() => setBuildChoice(item.id)}>
                    <span>
                      <strong>{buildLabel(item)}</strong>
                      <small>{itemText(item, 'uploadedDate', 'createdDate') ? formatDateTime(itemText(item, 'uploadedDate', 'createdDate')) : `ID ${item.id}`}</small>
                    </span>
                    <Badge value={itemText(item, 'processingState', 'state', 'status') || 'unknown'} />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </ResourceBlock>
      </section>
      {build && (
        <>
          <section className="asc-panel">
            <SectionTitle title={buildLabel(build)} detail="Build fields returned by Apple." />
            <DetailList item={build}
              omit={['id', 'warnings', 'review', 'notes', 'betaDetail', 'buildBetaDetail',
                'betaAppReviewSubmission', 'betaBuildLocalizations']} />
          </section>
          <BuildSignals build={build} />
        </>
      )}
      <section className="asc-panel">
        <SectionTitle title="Beta groups" detail="Internal and external TestFlight groups." />
        <ResourceBlock resource={groups} store={store} emptyTitle="No beta groups"
          emptyDetail="Apple did not return a TestFlight group.">
          {(items) => (
            <div className="asc-chip-list">
              {items.map((item) => (
                <button type="button" key={item.id} className={`asc-chip${item.id === currentGroupId ? ' is-selected' : ''}`}
                  aria-pressed={item.id === currentGroupId} onClick={() => setGroupChoice(item.id)}>
                  <strong>{groupLabel(item)}</strong>
                  <span>{itemBoolean(item, 'isInternalGroup') ? 'Internal' : 'External'} · {itemBoolean(item, 'publicLinkEnabled') ? 'link enabled' : `ID ${item.id}`}</span>
                </button>
              ))}
            </div>
          )}
        </ResourceBlock>
      </section>
      {group && (
        <section className="asc-panel">
          <SectionTitle title={`Testers · ${groupLabel(group)}`}
            action={itemBoolean(group, 'isInternalGroup') !== null
              ? <Badge value={itemBoolean(group, 'isInternalGroup') ? 'internal' : 'external'} />
              : undefined} />
          <ResourceBlock resource={testers} store={store} emptyTitle="No testers"
            emptyDetail="Apple returned no testers for this group.">
            {(items) => (
              <ul className="asc-people-list">
                {items.map((item) => (
                  <li key={item.id}>
                    <strong>{testerLabel(item)}</strong>
                    <span>{itemText(item, 'email', 'username') || 'No email returned'}</span>
                    {itemText(item, 'inviteType', 'state', 'status') && <Badge value={itemText(item, 'inviteType', 'state', 'status')} />}
                  </li>
                ))}
              </ul>
            )}
          </ResourceBlock>
        </section>
      )}
    </div>
  );
}

function ReviewStars({ rating }: { readonly rating: number }): ReactNode {
  return (
    <span className="asc-stars" role="img" aria-label={`${rating} out of 5 stars`}>
      <span aria-hidden="true">{'★'.repeat(rating)}{'☆'.repeat(Math.max(0, 5 - rating))}</span>
    </span>
  );
}

function ReviewDistribution({ items, onSelectRating }: {
  readonly items: readonly AscItem[];
  readonly onSelectRating: (rating: AscReviewRating) => void;
}): ReactNode {
  const distribution = useMemo(() => reviewDistribution(items), [items]);
  return (
    <section className="asc-review-summary" aria-label="Rating distribution">
      <div className="asc-review-summary__average">
        <strong>{distribution.average === null ? '—' : distribution.average.toFixed(1)}</strong>
        <span>Average rating</span>
        <small>{formatNumber(distribution.total)} rated reviews</small>
      </div>
      <ul className="asc-distribution">
        {distribution.ratings.map((bucket) => (
          <li key={bucket.rating}>
            <button type="button" className="asc-distribution__row" onClick={() => onSelectRating(bucket.rating)}
              aria-label={`${bucket.rating} star, ${formatNumber(bucket.count)} ${bucket.count === 1 ? 'review' : 'reviews'} (${bucket.percent} percent). Filter reviews`}>
              <span className="asc-distribution__label">{bucket.rating} star</span>{' '}
              <span className="asc-distribution__track" aria-hidden="true">
                <progress className="asc-distribution__meter" max={100} value={bucket.percent} aria-hidden="true" />
              </span>
              <span className="asc-distribution__count">{formatNumber(bucket.count)}</span>
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}

function ReviewCard({ store, review, returnFocus }: {
  readonly returnFocus: RefObject<HTMLButtonElement | null>;
  readonly store: AscController;
  readonly review: AscItem;
}): ReactNode {
  const composeId = useId();
  const respondButton = useRef<HTMLButtonElement>(null);
  const [open, setOpen] = useState(false);
  const [body, setBody] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const responseId = reviewResponseId(review);
  const answered = reviewAnswered(review);
  const rating = reviewRating(review);
  const prepared = async (): Promise<void> => {
    if (body.trim() === '') {
      setError('Write a response before reviewing it.');
      return;
    }
    returnFocus.current = respondButton.current;
    setBusy(true);
    setError(null);
    const result = await store.preparePublish(review.id, body);
    setBusy(false);
    if (result.ok) {
      setOpen(false);
      setBody('');
    } else {
      setError(result.error?.message ?? 'The response draft could not be prepared.');
    }
  };
  const remove = (trigger: HTMLButtonElement): void => {
    if (!responseId) return;
    returnFocus.current = trigger;
    const result = store.prepareDelete(responseId, review.id);
    if (!result.ok) setError(result.error?.message ?? 'The delete review could not be created.');
    else setError(null);
  };
  return (
    <li className="asc-review">
      <div className="asc-review__head">
        <div>
          <ReviewStars rating={rating} />
          <strong>{reviewTitle(review) || 'Untitled review'}</strong>
        </div>
        <span className="asc-review__meta">
          {reviewAuthor(review) || 'Anonymous'}{reviewTerritory(review) ? ` · ${reviewTerritory(review)}` : ''}
          {reviewCreatedAt(review) ? ` · ${formatDate(reviewCreatedAt(review))}` : ''}
        </span>
      </div>
      <p className="asc-review__body">{reviewBody(review) || 'No review text returned.'}</p>
      {answered && (
        <div className="asc-response">
          <span>Developer response{responseId ? ` · ID ${responseId}` : ''}</span>
          <p>{reviewResponseBody(review) || 'A response is present; its text was not returned.'}</p>
        </div>
      )}
      <div className="asc-review__actions">
        <button type="button" ref={respondButton} className="asc-button asc-button--secondary" aria-expanded={open} aria-controls={composeId}
          disabled={busy} onClick={() => setOpen((value) => !value)}>
          {answered ? 'Update response' : 'Respond'}
        </button>
        {responseId && (
          <button type="button" className="asc-button asc-button--danger" disabled={busy} onClick={(event) => remove(event.currentTarget)}>Review delete</button>
        )}
      </div>
      {open && (
        <div className="asc-compose" id={composeId}>
          <label htmlFor={`${composeId}-body`}>Developer response</label>
          <textarea id={`${composeId}-body`} value={body} maxLength={ASC_MAX_BODY_LENGTH} rows={4}
            onChange={(event) => setBody(event.target.value)}
            placeholder="Write the exact public response. It is not published until you review and approve it." />
          <div className="asc-compose__footer">
            <span>{body.length} / {ASC_MAX_BODY_LENGTH}</span>
            <button type="button" className="asc-button asc-button--primary" disabled={busy || body.trim() === ''}
              onClick={() => { void prepared(); }}>{busy ? 'Preparing…' : 'Review response'}</button>
          </div>
        </div>
      )}
      {error && <p className="asc-inline-error" role="alert">{error}</p>}
    </li>
  );
}

function ReviewStatisticsPanel({ reviews }: { readonly reviews: readonly AscItem[] }): ReactNode {
  const stats = useMemo(() => reviewStatistics(reviews), [reviews]);
  return (
    <section className="asc-panel" aria-label="Filtered review statistics">
      <SectionTitle title="Response and territory coverage"
        detail="Responded counts and territory rows follow the current search, rating and response-state filters." />
      <div className="asc-stat-grid">
        <Stat label="Filtered reviews" value={formatNumber(stats.total)} />
        <Stat label="Average rating" value={stats.average === null ? '—' : stats.average.toFixed(1)} />
        <Stat label="Responded" value={formatNumber(stats.responded)}
          detail={`${formatNumber(stats.unanswered)} unanswered`} />
      </div>
      <div className="asc-two-col">
        <div>
          <h3>Territories</h3>
          {stats.territories.length === 0
            ? <p className="asc-note">No territory values were returned for these reviews.</p>
            : (
              <ul className="asc-link-list" aria-label="Review territory breakdown">
                {stats.territories.map((territory) => (
                  <li key={territory.territory}>
                    <strong>{territory.territory}</strong>
                    <span>{formatNumber(territory.count)} reviews</span>
                  </li>
                ))}
              </ul>
            )}
        </div>
        <div>
          <h3>Response states</h3>
          {stats.responseStates.length === 0
            ? <p className="asc-note">No developer response state was returned.</p>
            : (
              <ul className="asc-link-list" aria-label="Response state breakdown">
                {stats.responseStates.map((state) => (
                  <li key={state.state}>
                    <strong>{humanizeState(state.state)}</strong>
                    <span>{formatNumber(state.count)} responses</span>
                  </li>
                ))}
              </ul>
            )}
        </div>
      </div>
    </section>
  );
}

function ReviewsTab({ store, appId, returnFocus }: {
  readonly returnFocus: RefObject<HTMLButtonElement | null>;
  readonly store: AscController;
  readonly appId: string;
}): ReactNode {
  useEnsure(store, 'reviews', { appId });
  const reviews = store.resource('reviews', { appId });
  const searchId = useId();
  const ratingId = useId();
  const statusId = useId();
  const sortId = useId();
  const [filters, setFilters] = useState<AscReviewFilters>(DEFAULT_ASC_REVIEW_FILTERS);
  const filtered = useMemo(() => filterAndSortReviews(reviews.items, filters), [reviews.items, filters]);
  const update = <K extends keyof AscReviewFilters>(key: K, value: AscReviewFilters[K]): void => {
    setFilters((current) => ({ ...current, [key]: value }));
  };
  const clear = (): void => setFilters(DEFAULT_ASC_REVIEW_FILTERS);
  return (
    <div className="asc-stack">
      <section className="asc-panel">
        <SectionTitle title="Ratings & reviews" detail="Review the distribution, search the returned page and answer customers." />
        <ResourceBlock resource={reviews} store={store} emptyTitle="No reviews returned"
          emptyDetail="Apple did not return customer reviews for this app." skeletonRows={4}>
          {(items) => (
            <>
              <ReviewDistribution items={items} onSelectRating={(rating) => update('rating', rating)} />
              <div className="asc-review-controls" role="search">
                <div className="asc-field">
                  <label htmlFor={searchId}>Search reviews</label>
                  <input id={searchId} type="search" value={filters.query} maxLength={200}
                    placeholder="Title, body, author or territory"
                    onChange={(event) => update('query', event.target.value)} />
                </div>
                <div className="asc-field">
                  <label htmlFor={ratingId}>Rating</label>
                  <select id={ratingId} value={String(filters.rating)}
                    onChange={(event) => update('rating', event.target.value === 'all' ? 'all' : Number(event.target.value) as AscReviewRating)}>
                    <option value="all">All ratings</option>
                    {[5, 4, 3, 2, 1].map((rating) => <option key={rating} value={rating}>{rating} stars</option>)}
                  </select>
                </div>
                <div className="asc-field">
                  <label htmlFor={statusId}>Response state</label>
                  <select id={statusId} value={filters.status}
                    onChange={(event) => update('status', event.target.value as AscReviewStatus)}>
                    <option value="all">All reviews</option>
                    <option value="unanswered">Unanswered</option>
                    <option value="answered">Answered</option>
                  </select>
                </div>
                <div className="asc-field">
                  <label htmlFor={sortId}>Sort</label>
                  <select id={sortId} value={filters.sort}
                    onChange={(event) => update('sort', event.target.value as AscReviewSort)}>
                    <option value="newest">Newest first</option>
                    <option value="oldest">Oldest first</option>
                    <option value="highest">Highest rating</option>
                    <option value="lowest">Lowest rating</option>
                  </select>
                </div>
              </div>
              <div className="asc-filter-summary" aria-live="polite">
                <span>Showing {formatNumber(filtered.length)} of {formatNumber(items.length)} returned reviews</span>
                <button type="button" className="asc-button asc-button--quiet" onClick={clear}>Clear filters</button>
              </div>
              <ReviewStatisticsPanel reviews={filtered} />
              {filtered.length === 0
                ? <EmptyState title="No reviews match" detail="Change the search or filters to see the returned reviews." />
                : <ul className="asc-review-list">{filtered.map((review) => <ReviewCard key={review.id} store={store} review={review} returnFocus={returnFocus} />)}</ul>}
              {reviews.hasMore && <p className="asc-note">Only the bounded first page is shown. Open App Store Connect for the complete review history.</p>}
            </>
          )}
        </ResourceBlock>
      </section>
    </div>
  );
}

function MonetizationTab({ store, appId }: {
  readonly store: AscController;
  readonly appId: string;
}): ReactNode {
  useEnsure(store, 'purchases', { appId });
  useEnsure(store, 'subscriptionGroups', { appId });
  const purchases = store.resource('purchases', { appId });
  const groups = store.resource('subscriptionGroups', { appId });
  const [groupChoice, setGroupChoice] = useState('');
  const currentGroupId = groups.items.some((item) => item.id === groupChoice) ? groupChoice : groups.items[0]?.id ?? '';
  useEffect(() => { if (currentGroupId && currentGroupId !== groupChoice) setGroupChoice(currentGroupId); }, [currentGroupId, groupChoice]);
  useEnsure(store, 'subscriptions', { groupId: currentGroupId }, currentGroupId !== '');
  const subscriptions = store.resource('subscriptions', { groupId: currentGroupId });
  const group = findById(groups.items, currentGroupId);
  return (
    <div className="asc-stack">
      <section className="asc-panel">
        <SectionTitle title="In-app purchases" detail="Products and their observed state." />
        <ResourceBlock resource={purchases} store={store} emptyTitle="No in-app purchases"
          emptyDetail="Apple returned no purchase rows for this app.">
          {(items) => (
            <div className="asc-card-grid">
              {items.map((item) => {
                const purchaseType = itemText(item, 'inAppPurchaseType');
                return (
                  <article className="asc-mini-card" key={item.id}>
                    <div><strong>{itemText(item, 'referenceName', 'name', 'productId', 'inAppPurchaseType') || `Purchase ${item.id}`}</strong>
                      {itemText(item, 'state', 'status', 'inAppPurchaseType') && <Badge value={itemText(item, 'state', 'status', 'inAppPurchaseType')} />}</div>
                    <code>{itemText(item, 'productId') || item.id}</code>
                    {purchaseType && <p className="asc-note">{humanizeState(purchaseType)}</p>}
                    <DetailList item={item} hideEmpty omit={['id', 'referenceName', 'productId', 'name', 'state', 'status', 'type', 'inAppPurchaseType']} />
                  </article>
                );
              })}
            </div>
          )}
        </ResourceBlock>
      </section>
      <section className="asc-panel">
        <SectionTitle title="Subscription groups" detail="Choose a group to read its subscriptions." />
        <ResourceBlock resource={groups} store={store} emptyTitle="No subscription groups"
          emptyDetail="Apple returned no subscription groups for this app.">
          {(items) => (
            <div className="asc-chip-list">
              {items.map((item) => {
                const title = groupLabel(item);
                const subtitle = itemText(item, 'state', 'referenceName');
                return (
                  <button type="button" key={item.id} className={`asc-chip${item.id === currentGroupId ? ' is-selected' : ''}`}
                    aria-pressed={item.id === currentGroupId} onClick={() => setGroupChoice(item.id)}>
                    <strong>{title}</strong>
                    {subtitle && subtitle !== title && <span>{humanizeState(subtitle)}</span>}
                  </button>
                );
              })}
            </div>
          )}
        </ResourceBlock>
      </section>
      {group && (
        <section className="asc-panel">
          <SectionTitle title={`Subscriptions · ${groupLabel(group)}`} />
          <ResourceBlock resource={subscriptions} store={store} emptyTitle="No subscriptions"
            emptyDetail="Apple returned no subscriptions for this group.">
            {(items) => (
              <div className="asc-card-grid">
                {items.map((item) => (
                  <article className="asc-mini-card" key={item.id}>
                    <div><strong>{itemText(item, 'referenceName', 'name', 'productId') || `Subscription ${item.id}`}</strong>
                      {itemText(item, 'state', 'status') && <Badge value={itemText(item, 'state', 'status')} />}</div>
                    <code>{itemText(item, 'productId') || item.id}</code>
                    <DetailList item={item} omit={['id', 'referenceName', 'name', 'productId', 'state', 'status']} />
                  </article>
                ))}
              </div>
            )}
          </ResourceBlock>
        </section>
      )}
    </div>
  );
}

function ChainLevel({ label, resource, store, selectedId, onSelect, emptyTitle, emptyDetail, enabled = true, waitTitle, waitDetail }: {
  readonly label: string;
  readonly resource: AscResource;
  readonly store: AscController;
  readonly selectedId: string;
  readonly onSelect: (id: string) => void;
  readonly emptyTitle: string;
  readonly emptyDetail: string;
  readonly enabled?: boolean;
  readonly waitTitle?: string;
  readonly waitDetail?: string;
}): ReactNode {
  return (
    <section className="asc-panel">
      <SectionTitle title={label} />
      {!enabled
        ? <EmptyState title={waitTitle ?? `Select ${label.toLowerCase()}`}
            detail={waitDetail ?? 'Choose the previous item to load this level.'} />
        : <ResourceBlock resource={resource} store={store} emptyTitle={emptyTitle} emptyDetail={emptyDetail} skeletonRows={2}>
            {(items) => (
              <ul className="asc-chain-list" aria-label={label}>
                {items.map((item) => (
                  <li key={item.id}>
                    <button type="button" className={`asc-chain${item.id === selectedId ? ' is-selected' : ''}`}
                      aria-pressed={item.id === selectedId} onClick={() => onSelect(item.id)}>
                      <span>{itemText(item, 'name', 'title', 'reportName', 'processingDate', 'granularity') || `${label} ${item.id}`}</span>
                      <code className="technical-only">{item.id}</code>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </ResourceBlock>}
    </section>
  );
}

function AnalyticsExplorer({ store, appId }: {
  readonly store: AscController;
  readonly appId: string;
}): ReactNode {
  useEnsure(store, 'analyticsRequests', { appId });
  const requests = store.resource('analyticsRequests', { appId });
  const [requestChoice, setRequestChoice] = useState('');
  const currentRequestId = requests.items.some((item) => item.id === requestChoice)
    ? requestChoice : requests.items[0]?.id ?? '';
  useEffect(() => { if (currentRequestId && currentRequestId !== requestChoice) setRequestChoice(currentRequestId); }, [currentRequestId, requestChoice]);
  useEnsure(store, 'analyticsReports', { requestId: currentRequestId }, currentRequestId !== '');
  const reports = store.resource('analyticsReports', { requestId: currentRequestId });
  const [reportChoice, setReportChoice] = useState('');
  const currentReportId = reports.items.some((item) => item.id === reportChoice)
    ? reportChoice : reports.items[0]?.id ?? '';
  useEffect(() => { if (currentReportId && currentReportId !== reportChoice) setReportChoice(currentReportId); }, [currentReportId, reportChoice]);
  useEnsure(store, 'analyticsInstances', { reportId: currentReportId }, currentReportId !== '');
  const instances = store.resource('analyticsInstances', { reportId: currentReportId });
  const [instanceChoice, setInstanceChoice] = useState('');
  const currentInstanceId = instances.items.some((item) => item.id === instanceChoice)
    ? instanceChoice : instances.items[0]?.id ?? '';
  useEffect(() => { if (currentInstanceId && currentInstanceId !== instanceChoice) setInstanceChoice(currentInstanceId); }, [currentInstanceId, instanceChoice]);
  useEnsure(store, 'analyticsSegments', { instanceId: currentInstanceId }, currentInstanceId !== '');
  const segments = store.resource('analyticsSegments', { instanceId: currentInstanceId });

  return (
    <div className="asc-stack">
      <p className="asc-note">Analytics resources are read one level at a time. Each level loads only after the previous item is selected.</p>
      <ChainLevel label="Analytics requests" resource={requests} store={store} selectedId={currentRequestId}
        onSelect={setRequestChoice} emptyTitle="No analytics requests" emptyDetail="Apple returned no analytics request rows." />
      <ChainLevel label="Reports" resource={reports} store={store} selectedId={currentReportId}
        onSelect={setReportChoice} emptyTitle="No reports" emptyDetail="This request has no report rows."
        enabled={currentRequestId !== ''} waitTitle="Select an analytics request"
        waitDetail="Reports load for the selected analytics request." />
      <ChainLevel label="Instances" resource={instances} store={store} selectedId={currentInstanceId}
        onSelect={setInstanceChoice} emptyTitle="No instances" emptyDetail="This report has no instance rows."
        enabled={currentReportId !== ''} waitTitle="Select a report"
        waitDetail="Instances load for the selected report." />
      <section className="asc-panel">
        <SectionTitle title="Segments" detail="Segment rows for the selected analytics instance." />
        {currentInstanceId
          ? <ResourceBlock resource={segments} store={store} emptyTitle="No segments"
              emptyDetail="Apple returned no downloadable segments for this report instance.">
              {(items) => (
                <ul className="asc-link-list" aria-label="Analytics segments">
                  {items.map((item) => {
                    const href = safeAscUrl(itemText(item, 'url'));
                    const checksum = itemText(item, 'checksum');
                    const size = itemNumber(item, 'sizeInBytes');
                    return (
                      <li key={item.id}>
                        <strong>{checksum || `Segment ${item.id}`}</strong>
                        <span>{size === null ? 'Size not returned' : `${formatNumber(size)} bytes`}</span>
                        {href
                          ? <a href={href} target="_blank" rel="noreferrer noopener">Download segment</a>
                          : <span>No safe download URL returned.</span>}
                      </li>
                    );
                  })}
                </ul>
              )}
            </ResourceBlock>
          : <EmptyState title="Select an instance" detail="Segments load for the selected analytics instance." />}
      </section>
    </div>
  );
}

function DiagnosticList({ resource, store }: {
  readonly resource: AscResource;
  readonly store: AscController;
}): ReactNode {
  return (
    <ResourceBlock resource={resource} store={store} emptyTitle="No diagnostics"
      emptyDetail="Apple returned no diagnostic rows for this app." skeletonRows={2}>
      {(items) => (
        <ul className="asc-diagnostics">
          {items.map((item) => {
            const severity = itemText(item, 'severity', 'level', 'state') || 'info';
            const rawTitle = itemText(item, 'title', 'name');
            const rawType = itemText(item, 'diagnosticType', 'signature', 'code');
            const heading = rawTitle || (rawType ? humanizeState(rawType) : `Diagnostic ${item.id}`);
            return (
              <li key={item.id}>
                <Badge value={severity} />
                <div>
                  <strong>{heading}</strong>
                  <p>{itemText(item, 'message', 'detail', 'description', 'insight', 'signature') || 'No detail returned.'}</p>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </ResourceBlock>
  );
}

function AnalyticsTab({ store, appId }: {
  readonly store: AscController;
  readonly appId: string;
}): ReactNode {
  useEnsure(store, 'metrics', { appId });
  useEnsure(store, 'diagnostics', { appId });
  const metrics = store.resource('metrics', { appId });
  const diagnostics = store.resource('diagnostics', { appId });
  const [vendor, setVendor] = useState('');
  const [submittedVendor, setSubmittedVendor] = useState('');
  const [reportType, setReportType] = useState<'SALES' | 'SUBSCRIPTION'>('SALES');
  const [submittedReportType, setSubmittedReportType] = useState<'SALES' | 'SUBSCRIPTION'>('SALES');
  const [vendorError, setVendorError] = useState<string | null>(null);
  const vendorId = useId();
  const reportTypeId = useId();
  const salesArgs = { vendorNumber: submittedVendor, body: { reportType: submittedReportType } };
  useEnsure(store, 'sales', salesArgs, /^[0-9]{1,20}$/u.test(submittedVendor));
  const sales = store.resource('sales', salesArgs);
  const submitSales = (): void => {
    if (!/^[0-9]{1,20}$/u.test(vendor)) {
      setVendorError('Enter the numeric vendor number from Sales and Trends.');
      setSubmittedVendor('');
      return;
    }
    setVendorError(null);
    setSubmittedVendor(vendor);
    setSubmittedReportType(reportType);
  };
  return (
    <div className="asc-stack">
      <section className="asc-panel">
        <SectionTitle title="Metrics" detail="Observed quality and account metrics for the selected app." />
        <ResourceBlock resource={metrics} store={store} emptyTitle="No metrics"
          emptyDetail="Apple returned no metric rows for this app.">
          {(items) => (
            <div className="asc-card-grid">
              {items.map((item) => {
                const heading = humanizeField(itemText(item, 'name', 'title', 'metric', 'metricCategory') || item.id);
                const rows = metricRows(item);
                const first = rows[0];
                const humanizedFirstLabel = first?.label ? humanizeField(first.label) : '';
                const firstMeta = first
                  ? [humanizedFirstLabel && humanizedFirstLabel.toLowerCase() !== heading.toLowerCase() ? humanizedFirstLabel : '', first.unit]
                      .filter(Boolean).join(' · ')
                  : '';
                return (
                  <article className="asc-mini-card asc-metric" key={item.id}>
                    <span>{heading}</span>
                    {first
                      ? (
                        <>
                          <strong>{first.value}</strong>
                          <small>{firstMeta || 'No unit returned'}{first.label && <code className="technical-only"> · {first.label}</code>}</small>
                          {rows.length > 1 && (
                            <ul className="asc-link-list" aria-label="Additional metric values">
                              {rows.slice(1).map((row, index) => (
                                <li key={`${row.label}-${index}`}>
                                  <strong>{row.label}</strong>
                                  <span>{row.value}{row.unit ? ` ${row.unit}` : ''}</span>
                                </li>
                              ))}
                            </ul>
                          )}
                        </>
                      )
                      : <strong>—</strong>}
                    <small>{[formatPlatform(itemText(item, 'platform')), itemText(item, 'version')]
                      .filter(Boolean).join(' · ') || 'No platform returned'}</small>
                  </article>
                );
              })}
            </div>
          )}
        </ResourceBlock>
      </section>
      <section className="asc-panel">
        <SectionTitle title="Diagnostics" detail="Warnings and quality diagnostics returned by Apple." />
        <DiagnosticList resource={diagnostics} store={store} />
      </section>
      <section className="asc-panel">
        <SectionTitle title="Sales and Trends" detail="Sales reports are vendor-wide, so they load only after you enter the vendor number." />
        <form className="asc-inline-form" onSubmit={(event) => { event.preventDefault(); submitSales(); }}>
          <div className="asc-field">
            <label htmlFor={reportTypeId}>Report type</label>
            <select id={reportTypeId} value={reportType}
              onChange={(event) => setReportType(event.target.value === 'SUBSCRIPTION' ? 'SUBSCRIPTION' : 'SALES')}>
              <option value="SALES">SALES · Sales</option>
              <option value="SUBSCRIPTION">SUBSCRIPTION · Subscriptions</option>
            </select>
          </div>
          <div className="asc-field">
            <label htmlFor={vendorId}>Vendor number</label>
            <input id={vendorId} inputMode="numeric" autoComplete="off" spellCheck={false} maxLength={20}
              aria-invalid={!!vendorError} aria-describedby={vendorError ? `${vendorId}-error` : undefined}
              value={vendor} onChange={(event) => { setVendor(event.target.value); setVendorError(null); }} placeholder="e.g. 12345678" />
          </div>
          <button type="submit" className="asc-button asc-button--secondary">Load sales</button>
        </form>
        {vendorError && <p id={`${vendorId}-error`} className="asc-inline-error" role="alert">{vendorError}</p>}
        {submittedVendor && (
          <ResourceBlock resource={sales} store={store} emptyTitle="No sales rows"
            emptyDetail={`Apple returned no ${submittedReportType} rows for this vendor number.`}>
            {(items) => (
              <div className="asc-card-grid">
                {items.map((item) => (
                  <article className="asc-mini-card" key={item.id}>
                    <strong>{itemText(item, 'title', 'name', 'reportType', 'units') || `Sales ${item.id}`}</strong>
                    <DetailList item={item} omit={['id']} />
                  </article>
                ))}
              </div>
            )}
          </ResourceBlock>
        )}
      </section>
      <AnalyticsExplorer store={store} appId={appId} />
    </div>
  );
}

function CapabilitiesTab({ store, appId, app }: {
  readonly store: AscController;
  readonly appId: string;
  readonly app: AscItem | null;
}): ReactNode {
  const capabilityArgs = appId ? { appId } : {};
  useEnsure(store, 'capabilities', capabilityArgs);
  const capabilities = store.resource('capabilities', capabilityArgs);
  const links = useMemo(() => ascConsoleLinks(appId), [appId]);
  const appStoreLink = useMemo(() => {
    const direct = safeLink(app, ['appStoreUrl', 'storeUrl']);
    return direct ?? ascPublicAppStoreUrl(appId);
  }, [appId, app]);
  return (
    <div className="asc-stack">
      <section className="asc-panel">
        <SectionTitle title="API capabilities" detail="Fixed operations this installed dashboard can request." />
        <ResourceBlock resource={capabilities} store={store} emptyTitle="No capability rows"
          emptyDetail="Available actions could not be determined. Use the links below to open App Store Connect.">
          {(items) => (
            <ul className="asc-capability-list">
              {items.map((item) => {
                const supported = itemBoolean(item, 'supported', 'available', 'enabled');
                const label = itemText(item, 'name', 'operation', 'title') || humanizeField(item.id);
                const roles = stringList(item.roles);
                const limitations = stringList(item.limitations);
                const endpoints = safeLinks(item.consoleLinks);
                const roleSource = itemText(item, 'roleSource');
                const kind = itemText(item, 'kind');
                const operation = itemText(item, 'operation');
                const requiresConfirmation = itemBoolean(item, 'requiresConfirmation') === true;
                return (
                  <li key={item.id}>
                    <div>
                      <strong>{label}</strong>
                      {itemText(item, 'summary', 'description', 'detail', 'reason') && (
                        <p>{itemText(item, 'summary', 'description', 'detail', 'reason')}</p>
                      )}
                      {(kind || operation || requiresConfirmation) && (
                        <p className="asc-note">
                          {[kind ? `${kind} operation` : '', operation ? `operation ${operation}` : '',
                            requiresConfirmation ? 'requires explicit confirmation' : ''].filter(Boolean).join(' · ')}
                        </p>
                      )}
                      {roles.length > 0 && (
                        <div className="asc-chip-list" aria-label={`Roles for ${label}`}>
                          {roles.map((role) => <span className="asc-role-pill" key={role}>{role}</span>)}
                        </div>
                      )}
                      {stringList(item.endpoints).map((endpoint) => (
                        <p key={endpoint} className="technical-only"><code>{endpoint}</code></p>
                      ))}
                      {roleSource && <p className="asc-note">{roleSource}</p>}
                      {endpoints.length > 0 && (
                        <div className="asc-console-links" aria-label={`Console endpoints for ${label}`}>
                          {endpoints.map((link) => (
                            <a key={`${link.href}-${link.label}`} href={link.href} target="_blank" rel="noreferrer noopener">
                              <strong>{link.label}</strong>
                              <span>{link.href}</span>
                            </a>
                          ))}
                        </div>
                      )}
                      {limitations.length > 0 && (
                        <ul className="asc-link-list" aria-label={`Limitations for ${label}`}>
                          {limitations.map((limitation, index) => (
                            <li key={index}><span>{limitation}</span></li>
                          ))}
                        </ul>
                      )}
                    </div>
                    <Badge value={supported === null ? itemText(item, 'status', 'state') || 'unknown' : supported ? 'available' : 'unavailable'} />
                  </li>
                );
              })}
            </ul>
          )}
        </ResourceBlock>
      </section>
      <section className="asc-panel">
        <SectionTitle title="Console links" detail="Only credential-free HTTPS Apple links are emitted." />
        <div className="asc-console-links">
          {links.map((link) => (
            <a key={link.id} href={link.href} target="_blank" rel="noreferrer noopener">
              <strong>{link.label}</strong>
              <span>{link.description}</span>
            </a>
          ))}
          {appStoreLink && (
            <a href={appStoreLink} target="_blank" rel="noreferrer noopener">
              <strong>Public App Store page</strong>
              <span>{appName(app)} · safe Apple link</span>
            </a>
          )}
        </div>
        {!appId && <p className="asc-note">Select an app to add app-specific console links.</p>}
      </section>
      <section className="asc-panel">
        <SectionTitle title="Selected app fields" detail="Values available to the console without another read." />
        {app ? <DetailList item={app} /> : <EmptyState title="No app selected" detail="Choose a portfolio app to inspect its identifiers." />}
      </section>
    </div>
  );
}

function MutationDialog({ store, prepared, mutation, returnFocus }: {
  readonly returnFocus: RefObject<HTMLButtonElement | null>;
  readonly store: AscController;
  readonly prepared: AscPreparedAction;
  readonly mutation: AscViewState['mutation'];
}): ReactNode {
  const titleId = useId();
  const descriptionId = useId();
  const checkboxId = useId();
  const dialogRef = useRef<HTMLDivElement>(null);
  const [reviewed, setReviewed] = useState(false);
  const submitting = prepared.state === 'submitting' || mutation.phase === 'submitting';
  const success = prepared.state === 'success' || mutation.phase === 'success';
  const error = mutation.error;
  useEffect(() => {
    const trigger = returnFocus.current ?? (document.activeElement instanceof HTMLElement ? document.activeElement : null);
    setReviewed(false);
    dialogRef.current?.focus();
    return () => { if (trigger?.isConnected) trigger.focus(); };
  }, [prepared.token, returnFocus]);
  const close = (): void => { store.discardPrepared(); };
  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>): void => {
    if (event.key === 'Escape' && !submitting) {
      event.stopPropagation();
      close();
      return;
    }
    if (event.key !== 'Tab') return;
    const focusable = event.currentTarget.querySelectorAll<HTMLElement>(
      'button:not([disabled]), input:not([disabled]), textarea:not([disabled]), select:not([disabled]), a[href]');
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (!first || !last) {
      event.preventDefault();
      dialogRef.current?.focus();
      return;
    }
    if (event.shiftKey && (document.activeElement === first || document.activeElement === dialogRef.current)) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  };
  const publish = prepared.kind === 'publish-response';
  const appRecord = findById(store.getSnapshot().apps.items, prepared.appId);
  const review = store.resource('reviews', { appId: prepared.appId }).items.find((item) => item.id === prepared.reviewId);
  return (
    <div className="asc-dialog-backdrop" onMouseDown={(event) => {
      if (event.target === event.currentTarget && !submitting) close();
    }} onKeyDown={onKeyDown}>
      <div className="asc-dialog" role="dialog" aria-modal="true" aria-labelledby={titleId} aria-describedby={descriptionId}
        ref={dialogRef} tabIndex={-1}>
        <div className="asc-dialog__head">
          <div>
            <p className="asc-eyebrow">{success ? 'Completed' : 'Review then explicitly approve'}</p>
            <h2 id={titleId}>
              {success ? (publish ? 'Response submitted' : 'Response deleted')
                : (publish ? 'Review response before publishing' : 'Review response before deleting')}
            </h2>
          </div>
          <button type="button" className="icon-button" aria-label="Close review approval" disabled={submitting} onClick={close}><Icon name="close" size={16} /></button>
        </div>
        <p id={descriptionId}>
          {success
            ? mutation.message
            : publish
              ? 'Approve this response to send it to Apple for publication.'
              : 'Approve deletion to remove this developer response.'}
        </p>
        <dl className="asc-detail-list">
          <div><dt>App</dt><dd>{appRecord ? `${appName(appRecord)} (${prepared.appId})` : prepared.appId}</dd></div>
          <div><dt>Review</dt><dd>{review ? [itemText(review, 'title'), itemText(review, 'reviewerNickname')].filter(Boolean).join(' · ') || prepared.reviewId : (prepared.reviewId ?? 'Not returned')}<code className="technical-only"> {prepared.reviewId}</code></dd></div>
          {review && <div><dt>Customer review</dt><dd>
            <strong>{itemText(review, 'title')}</strong>
            <p>{itemText(review, 'body')}</p>
            <small>{[itemText(review, 'reviewerNickname'), itemText(review, 'territory')].filter(Boolean).join(' · ')}</small>
          </dd></div>}
          {!publish && <div><dt>Response ID</dt><dd>{prepared.responseId}</dd></div>}
          {!publish && review && <div><dt>Response to delete</dt><dd>{itemText(review, 'responseBody')}</dd></div>}
          {publish && prepared.body && <div><dt>Exact response</dt><dd><span className="asc-dialog__body">{prepared.body}</span></dd></div>}
        </dl>
        {error && (
          <div className="asc-error" role="alert">
            <div><strong>{error.message}</strong><code className="technical-only">{error.code}</code></div>
          </div>
        )}
        {!success && !error && (
          <label className="asc-confirm" htmlFor={checkboxId}>
            <input id={checkboxId} type="checkbox" checked={reviewed} disabled={submitting}
              onChange={(event) => setReviewed(event.target.checked)} />
            <span>{publish
              ? 'I reviewed the app, review and exact public response.'
              : 'I reviewed the app and the exact response to delete.'}</span>
          </label>
        )}
        {!success && !error && <p className="asc-note">No automatic retry occurs. If the reply is uncertain, refresh before preparing another change.</p>}
        <div className="asc-dialog__actions">
          {success || error
            ? <button type="button" className="asc-button asc-button--secondary" onClick={close}>Done</button>
            : <>
              <button type="button" className="asc-button asc-button--secondary" disabled={submitting} onClick={close}>Cancel</button>
              <button type="button"
                className={`asc-button ${publish ? 'asc-button--primary' : 'asc-button--danger'}`}
                disabled={!reviewed || submitting}
                onClick={() => { void store.approve(prepared); }}>
                {submitting ? 'Submitting…' : publish ? 'Approve publish' : 'Approve delete'}
              </button>
            </>}
        </div>
      </div>
    </div>
  );
}

function SetupPrompt({ onRetry }: { readonly onRetry: () => void }): ReactNode {
  return (
    <div className="asc-empty" role="status">
      <strong>Connect App Store Connect to view your apps</strong>
      <span>Open Signing &amp; accounts to link an App Store Connect .p8 key, Key ID, and Issuer ID. Once linked, retry here to load your portfolio.</span>
      <div className="asc-review__actions">
        <button type="button" className="asc-button asc-button--secondary" onClick={onRetry}>Retry</button>
      </div>
    </div>
  );
}

function AppSelectionPrompt({ state, store }: {
  readonly state: AscViewState;
  readonly store: AscController;
}): ReactNode {
  if (state.apps.status === 'loading' || state.apps.status === 'idle') return <Skeleton rows={4} />;
  if (state.apps.status === 'error') {
    const code = state.apps.error?.code;
    if (code === 'asc_dashboard_unavailable' || code === 'runtime-unavailable') {
      return <SetupPrompt onRetry={() => { void store.refresh('apps'); }} />;
    }
    return <ErrorState error={state.apps.error ?? {
      code: 'apps-unavailable',
      message: 'The app portfolio could not be read.',
    }} onRetry={() => { void store.refresh('apps'); }} />;
  }
  return <EmptyState title="No App Store Connect app selected"
    detail={state.apps.items.length ? "Choose an app above to see its store information." : "Check the linked account’s app access, then refresh the app list."} />;
}

export function AppleStoreDashboard({
  controller,
  controllerOptions,
  className,
}: AppleStoreDashboardProps): ReactNode {
  const { store } = useDashboardStore(controller, controllerOptions);
  const state = useSyncExternalStore(store.subscribe, store.getSnapshot, store.getSnapshot);
  const versions = store.resource('versions', { appId: state.selectedAppId ?? '' });
  const app = findById(state.apps.items, state.selectedAppId);
  const tabBase = useId();
  const autoSelected = useRef(false);
  const returnFocus = useRef<HTMLButtonElement>(null);

  useEffect(() => { void store.ensure('apps'); }, [store]);
  useEffect(() => {
    if (state.apps.status !== 'success' && state.apps.status !== 'empty') return;
    if (state.selectedAppId) {
      autoSelected.current = true;
      if (!state.apps.hasMore && !state.apps.items.some((item) => item.id === state.selectedAppId)) {
        store.selectApp(null);
      }
      return;
    }
    if (!autoSelected.current && state.apps.items[0]) {
      autoSelected.current = true;
      store.selectApp(state.apps.items[0].id);
    }
  }, [store, state.apps.status, state.apps.items, state.apps.hasMore, state.selectedAppId]);

  const onTabKeyDown = (event: KeyboardEvent<HTMLDivElement>): void => {
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const isRtl = typeof getComputedStyle === 'function' && getComputedStyle(event.currentTarget).direction === 'rtl';
    const forwardKey = isRtl ? 'ArrowLeft' : 'ArrowRight';
    const backwardKey = isRtl ? 'ArrowRight' : 'ArrowLeft';
    const current = ASC_TABS.indexOf(state.tab);
    let next = current;
    if (event.key === forwardKey) next = (current + 1) % ASC_TABS.length;
    else if (event.key === backwardKey) next = (current - 1 + ASC_TABS.length) % ASC_TABS.length;
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = ASC_TABS.length - 1;
    else return;
    event.preventDefault();
    const tab = ASC_TABS[next]!;
    store.setTab(tab);
    document.getElementById(`${tabBase}-tab-${tab}`)?.focus();
  };

  const content = (): ReactNode => {
    if (!state.selectedAppId) return <AppSelectionPrompt state={state} store={store} />;
    switch (state.tab) {
      case 'overview':
        return <OverviewTab store={store} appId={state.selectedAppId} app={app} />;
      case 'versions':
        return <VersionsTab store={store} appId={state.selectedAppId} />;
      case 'builds':
        return <BuildsTab store={store} appId={state.selectedAppId} />;
      case 'reviews':
        return <ReviewsTab returnFocus={returnFocus} store={store} appId={state.selectedAppId} />;
      case 'monetization':
        return <MonetizationTab store={store} appId={state.selectedAppId} />;
      case 'analytics':
        return <AnalyticsTab store={store} appId={state.selectedAppId} />;
      case 'capabilities':
        return <CapabilitiesTab store={store} appId={state.selectedAppId} app={app} />;
      default:
        return null;
    }
  };

  return (
    <section className={`asc-dashboard${className ? ` ${className}` : ''}`} aria-label="App Store Connect store console">
      <DashboardHeader store={store} state={state} app={app} versions={versions.items} />
      <div className="asc-tabbar" role="tablist" aria-label="Store console sections" onKeyDown={onTabKeyDown}>
        {ASC_TABS.map((tab) => (
          <button key={tab} type="button" role="tab" id={`${tabBase}-tab-${tab}`}
            aria-selected={state.tab === tab} aria-controls={`${tabBase}-panel`}
            tabIndex={state.tab === tab ? 0 : -1}
            className={`asc-tab${state.tab === tab ? ' is-active' : ''}`}
            onClick={() => store.setTab(tab)}>
            {ASC_TAB_LABELS[tab]}
          </button>
        ))}
      </div>
      <div className="asc-tabpanel" role="tabpanel" id={`${tabBase}-panel`}
        aria-labelledby={`${tabBase}-tab-${state.tab}`} tabIndex={0}>
        {content()}
      </div>
      {state.prepared && <MutationDialog returnFocus={returnFocus} store={store} prepared={state.prepared} mutation={state.mutation} />}
    </section>
  );
}

export default AppleStoreDashboard;
