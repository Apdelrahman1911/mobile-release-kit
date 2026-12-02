import { useEffect, useMemo, useState, useSyncExternalStore } from 'react';
import type { ReactNode } from 'react';
import type { Page } from '../types.ts';
import { Badge, PageHeading } from '../components/Common.tsx';
import { Icon } from '../components/Icon.tsx';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../ui/index.ts';
import { AscController, DEFAULT_ASC_INVOKER } from '../storeConsole/ascController.ts';
import { PlayDashboardController } from '../storeConsole/playController.ts';
import { createUnifiedStorePortfolioLoader } from '../storeConsole/portfolioProviders.ts';
import { UnifiedStoreController } from '../storeConsole/unifiedStore.ts';
import type { PlayAuthMode, PlayInvoke, PlayNavigationTarget } from '../storeConsole/playTypes.ts';
import type { StoreProvider, UnifiedStoreApp } from '../storeConsole/unifiedStore.ts';
import { AppleStoreDashboard } from '../components/store-console/AppleStoreDashboard.tsx';
import { GooglePlayDashboard } from '../components/store-console/GooglePlayDashboard.tsx';
import { UnifiedStorePortfolio } from '../components/store-console/UnifiedStorePortfolio.tsx';
import { createPreviewAscInvoker, createPreviewPlayInvoke } from '../storeConsole/previewFixtures.ts';

export interface StoreConsoleProps {
  portfolio?: ReactNode;
  appStoreConnect?: ReactNode;
  googlePlay?: ReactNode;
  projectName: string | null;
  androidApplicationId: string;
  iosBundleId: string;
  preview: boolean;
  onNavigate: (page: Page) => void;
}

const nativePlayInvoke: PlayInvoke = async (command, args) => {
  const { invoke } = await import('@tauri-apps/api/core');
  return invoke<unknown>(command, args);
};

function mapPlayTarget(target: PlayNavigationTarget): Page {
  if (target.page === 'accounts') return 'credentials';
  if (target.page === 'listing') return 'metadata';
  if (target.page === 'details') return 'store-console';
  return 'releases';
}

export function StoreConsole(props: StoreConsoleProps) {
  const { projectName, androidApplicationId, iosBundleId, preview, onNavigate } = props;
  const [activeTab, setActiveTab] = useState<'portfolio' | 'app-store' | 'google-play'>('portfolio');
  const [playAuthMode, setPlayAuthMode] = useState<PlayAuthMode>('vault');

  const accountId = useMemo(
    () => (preview ? 'preview-workspace' : (projectName?.trim() || 'workspace-default')),
    [preview, projectName],
  );
  const effectiveAndroidId = androidApplicationId.trim() || (preview ? 'com.example.northstar' : '');
  const effectiveIosBundleId = iosBundleId.trim() || (preview ? 'com.example.northstar' : '');

  const controllers = useMemo(() => {
    const ascInvoker = preview
      ? createPreviewAscInvoker(effectiveIosBundleId, projectName ?? 'Northstar Notes')
      : DEFAULT_ASC_INVOKER;
    const playInvoker = preview
      ? createPreviewPlayInvoke(effectiveAndroidId, projectName ?? 'Northstar Notes')
      : nativePlayInvoke;

    const asc = new AscController({ invoke: ascInvoker });
    const play = new PlayDashboardController({
      invoke: playInvoker,
      account: { id: accountId, label: projectName ?? (preview ? 'Northstar Notes (Example)' : 'Workspace') },
      packages: effectiveAndroidId
        ? [{ packageName: effectiveAndroidId, label: projectName ?? effectiveAndroidId, authMode: preview ? 'adc' : playAuthMode }]
        : [],
      readEditConsent: preview,
    });
    const loader = createUnifiedStorePortfolioLoader({
      apple: asc,
      appleAccountId: accountId,
      play,
      editConsent: () => preview || play.getSnapshot().readEditConsent,
    });
    const unified = new UnifiedStoreController({
      load: loader,
      configuration: {
        accountId,
        accountLabel: projectName ?? (preview ? 'Northstar Notes (Example)' : 'Workspace'),
        appleAppIds: [],
        googlePackages: effectiveAndroidId
          ? [{ packageName: effectiveAndroidId, label: projectName ?? effectiveAndroidId, authMode: preview ? 'adc' : playAuthMode }]
          : [],
      },
    });
    return { asc, play, unified };
  }, [accountId, effectiveAndroidId, effectiveIosBundleId, playAuthMode, preview, projectName]);

  useEffect(() => {
    if (preview) {
      void controllers.unified.refresh({ force: true });
      void controllers.play.refresh(undefined, { force: true });
    }
    return () => {
      controllers.unified.dispose();
      controllers.play.dispose();
      controllers.asc.dispose();
    };
  }, [controllers, preview]);

  const unifiedState = useSyncExternalStore(
    controllers.unified.subscribe,
    controllers.unified.getSnapshot,
    controllers.unified.getSnapshot,
  );
  const playState = useSyncExternalStore(
    controllers.play.subscribe,
    controllers.play.getSnapshot,
    controllers.play.getSnapshot,
  );

  const portfolioActions = useMemo(() => ({
    refresh: (options?: { force?: boolean }) => { void controllers.unified.refresh(options); },
    updateFilters: (patch: Parameters<UnifiedStoreController['updateFilters']>[0]) => {
      controllers.unified.updateFilters(patch);
    },
    resetFilters: () => { controllers.unified.resetFilters(); },
  }), [controllers.unified]);

  const playActions = useMemo(() => ({
    refresh: (pkg?: string, options?: { force?: boolean }) => { void controllers.play.refresh(pkg, options); },
    selectPackage: (pkg: string) => { controllers.play.selectPackage(pkg); },
    setAuthMode: (pkg: string, mode: PlayAuthMode) => {
      setPlayAuthMode(mode);
      controllers.play.setPackageAuthMode(pkg, mode);
    },
    acknowledgeReadEditRisk: (acknowledged: boolean) => { controllers.play.setReadEditConsent(acknowledged); },
    startReply: (reviewId: string) => { controllers.play.startReply(reviewId); },
    setReplyText: (text: string) => { controllers.play.setReplyText(text); },
    prepareReply: () => { void controllers.play.prepareReply(); },
    acknowledgeEditRisk: (acknowledged: boolean) => { controllers.play.acknowledgeEditRisk(acknowledged); },
    submitReply: () => { void controllers.play.submitReply(); },
    cancelReply: () => { controllers.play.cancelReply(); },
  }), [controllers.play]);

  const openDetails = (app: UnifiedStoreApp) => {
    if (app.provider === 'apple') {
      controllers.asc.selectApp(app.appId);
      setActiveTab('app-store');
    } else {
      controllers.play.selectPackage(app.appId);
      setActiveTab('google-play');
    }
  };

  const openAccounts = (_provider: StoreProvider) => onNavigate('credentials');

  return (
    <div className="store-console">
      <PageHeading
        eyebrow="WORKSPACE"
        title="Store Console"
        description="Unified read-only portfolio and management views for App Store Connect and Google Play Console. Mutating actions always require explicit review and approval."
      >
        <div className="store-console-header-badges" style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
          <Badge tone={preview ? 'warning' : 'neutral'}>
            {preview ? 'Example data' : projectName ? projectName : 'No project selected'}
          </Badge>
          <button type="button" className="button small secondary" onClick={() => onNavigate('credentials')}>
            <Icon name="key" size={14} />Signing &amp; accounts
          </button>
        </div>
      </PageHeading>

      <section className="card store-identity-card" aria-label="Configured app identity" style={{ marginBottom: '1rem' }}>
        <div className="store-card-heading">
          <div>
            <span className="eyebrow">CONFIGURED IDENTIFIERS</span>
            <h2>{projectName ?? 'No project selected'}</h2>
          </div>
          <Badge tone="neutral">Read-only binding</Badge>
        </div>
        <dl className="store-identity-list">
          <div>
            <dt><Icon name="apple" size={16} />App Store bundle ID</dt>
            <dd>{iosBundleId || 'Not configured'}</dd>
          </div>
          <div>
            <dt><Icon name="android" size={16} />Play application ID</dt>
            <dd>{androidApplicationId || 'Not configured'}</dd>
          </div>
        </dl>
      </section>

      <Tabs
        defaultValue="portfolio"
        value={activeTab}
        onValueChange={(next) => {
          if (next === 'portfolio' || next === 'app-store' || next === 'google-play') setActiveTab(next);
        }}
      >
        <TabsList aria-label="Store console views">
          <TabsTrigger value="portfolio"><Icon name="dashboard" size={16} />Portfolio</TabsTrigger>
          <TabsTrigger value="app-store"><Icon name="apple" size={16} />App Store Connect</TabsTrigger>
          <TabsTrigger value="google-play"><Icon name="play" size={16} />Google Play</TabsTrigger>
        </TabsList>

        <TabsContent value="portfolio">
          {props.portfolio ?? (
            <UnifiedStorePortfolio
              state={unifiedState}
              actions={portfolioActions}
              onOpenDetails={openDetails}
              onOpenBuild={() => onNavigate('releases')}
              onOpenListing={() => onNavigate('metadata')}
              onOpenAccounts={openAccounts}
            />
          )}
        </TabsContent>

        <TabsContent value="app-store">
          {props.appStoreConnect ?? <AppleStoreDashboard controller={controllers.asc} />}
        </TabsContent>

        <TabsContent value="google-play">
          {props.googlePlay ?? (
            <GooglePlayDashboard
              state={playState}
              actions={playActions}
              onNavigate={(target) => onNavigate(mapPlayTarget(target))}
            />
          )}
        </TabsContent>
      </Tabs>
    </div>
  );
}

export default StoreConsole;
