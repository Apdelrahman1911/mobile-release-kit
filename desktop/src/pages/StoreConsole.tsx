import { useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import type { ReactNode } from 'react';
import type { Page } from '../types.ts';
import { PageHeading } from '../components/Common.tsx';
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
import { DirectDeliveryPanel } from '../components/store-console/DirectDeliveryPanel.tsx';
import { createPreviewAscInvoker, createPreviewPlayInvoke } from '../storeConsole/previewFixtures.ts';

export interface StoreConsoleProps {
  portfolio?: ReactNode;
  appStoreConnect?: ReactNode;
  googlePlay?: ReactNode;
  projectId?: string | null;
  projectName: string | null;
  androidApplicationId: string;
  iosBundleId: string;
  iosAppStoreAppId?: string;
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
  const { projectId = null, projectName, androidApplicationId, iosBundleId, iosAppStoreAppId = '', preview, onNavigate } = props;
  type StoreTab = 'portfolio' | 'app-store' | 'google-play' | 'direct-delivery';
  const [activeTab, setActiveTab] = useState<StoreTab>('portfolio');
  const [visitedTabs, setVisitedTabs] = useState<ReadonlySet<StoreTab>>(() => new Set<StoreTab>(['portfolio']));
  const selectTab = (next: StoreTab) => {
    setActiveTab(next);
    setVisitedTabs((prev) => (prev.has(next) ? prev : new Set([...prev, next])));
  };
  const playAuthModeRef = useRef<PlayAuthMode>('vault');

  const accountId = useMemo(
    () => (preview ? 'preview-workspace' : (projectName?.trim() || 'workspace-default')),
    [preview, projectName],
  );
  const effectiveAndroidId = androidApplicationId.trim() || (preview ? 'com.example.northstar' : '');
  const effectiveIosBundleId = iosBundleId.trim() || (preview ? 'com.example.northstar' : '');

  const controllers = useMemo(() => {
    const initialAuthMode: PlayAuthMode = preview ? 'adc' : playAuthModeRef.current;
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
        ? [{ packageName: effectiveAndroidId, label: projectName ?? effectiveAndroidId, authMode: initialAuthMode }]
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
          ? [{ packageName: effectiveAndroidId, label: projectName ?? effectiveAndroidId, authMode: initialAuthMode }]
          : [],
      },
    });
    return { asc, play, unified };
  }, [accountId, effectiveAndroidId, effectiveIosBundleId, preview, projectName]);

  useEffect(() => {
    if (preview) {
      void controllers.unified.refresh({ force: true });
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
      playAuthModeRef.current = mode;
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

  const consoleRoot = useRef<HTMLDivElement>(null);
  const openDetails = (app: UnifiedStoreApp) => {
    if (app.provider === 'apple') {
      controllers.asc.selectApp(app.appId);
    } else {
      controllers.play.selectPackage(app.appId);
    }
    const tab: StoreTab = app.provider === 'apple' ? 'app-store' : 'google-play';
    selectTab(tab);
    consoleRoot.current?.querySelector<HTMLButtonElement>(`[role="tab"][data-value="${tab}"]`)?.focus();
  };

  const activePlayAuthMode: PlayAuthMode =
    playState.packages.find((pkg) => pkg.packageName === (playState.selectedPackageName ?? effectiveAndroidId))?.authMode
    ?? (preview ? 'adc' : playAuthModeRef.current);

  const openAccounts = (_provider: StoreProvider) => onNavigate('credentials');

  return (
    <div className="store-console" ref={consoleRoot}>
      <PageHeading
        eyebrow="WORKSPACE"
        title="Store Console"
        description={<span className="store-identifiers" role="group" aria-label="Configured app identity">
          <span><Icon name="apple" size={14} />App Store bundle ID <code>{iosBundleId || 'Not configured'}</code></span>
          <span><Icon name="android" size={14} />Play application ID <code>{androidApplicationId || 'Not configured'}</code></span>
        </span>}
      >
        <button type="button" className="button small secondary" onClick={() => onNavigate('credentials')}>
            <Icon name="key" size={14} />Signing &amp; accounts
        </button>
      </PageHeading>

      <Tabs
        defaultValue="portfolio"
        value={activeTab}
        onValueChange={(next) => {
          if (next === 'portfolio' || next === 'app-store' || next === 'google-play' || next === 'direct-delivery') selectTab(next);
        }}
      >
        <TabsList aria-label="Store console views">
          <TabsTrigger value="portfolio"><Icon name="dashboard" size={16} />Portfolio</TabsTrigger>
          <TabsTrigger value="app-store"><Icon name="apple" size={16} />App Store Connect</TabsTrigger>
          <TabsTrigger value="google-play"><Icon name="play" size={16} />Google Play</TabsTrigger>
          <TabsTrigger value="direct-delivery"><Icon name="rocket" size={16} />Direct Delivery</TabsTrigger>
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
          {(activeTab === 'app-store' || visitedTabs.has('app-store')) && (
            props.appStoreConnect ?? <AppleStoreDashboard controller={controllers.asc} />
          )}
        </TabsContent>

        <TabsContent value="google-play">
          {(activeTab === 'google-play' || visitedTabs.has('google-play')) && (
            props.googlePlay ?? (
              <GooglePlayDashboard
                state={playState}
                actions={playActions}
                onNavigate={(target) => {
                  if (target.page === 'details') {
                    controllers.play.selectPackage(target.packageName);
                    return;
                  }
                  onNavigate(mapPlayTarget(target));
                }}
              />
            )
          )}
        </TabsContent>

        <TabsContent value="direct-delivery">
          {(activeTab === 'direct-delivery' || visitedTabs.has('direct-delivery')) && (
            <DirectDeliveryPanel
              key={projectId ?? (preview ? 'preview' : 'no-project')}
              androidApplicationId={effectiveAndroidId}
              iosBundleId={effectiveIosBundleId}
              iosAppStoreAppId={iosAppStoreAppId}
              initialPlayAuthMode={activePlayAuthMode}
              preview={preview}
              onOpenAccounts={() => onNavigate('credentials')}
            />
          )}
        </TabsContent>
      </Tabs>
    </div>
  );
}

export default StoreConsole;
