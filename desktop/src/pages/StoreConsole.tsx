import type { ReactNode } from 'react';
import type { Page } from '../types.ts';
import { Badge, PageHeading } from '../components/Common.tsx';
import { Icon } from '../components/Icon.tsx';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../ui/index.ts';

interface StoreConsoleProps {
  portfolio?: ReactNode;
  appStoreConnect?: ReactNode;
  googlePlay?: ReactNode;
  projectName: string | null;
  androidApplicationId: string;
  iosBundleId: string;
  preview: boolean;
  onNavigate: (page: Page) => void;
}

function ProviderPlaceholder({ name, icon }: { name: string; icon: 'apple' | 'play' }) {
  return <section className="card store-slot" aria-label={name}>
    <div className="store-slot-heading"><Icon name={icon} size={22} />
      <div><h2>{name}</h2><p>No Store data has been loaded for this workspace.</p></div>
      <Badge>Read-only</Badge>
    </div>
  </section>;
}

function Portfolio({ projectName, androidApplicationId, iosBundleId, preview, onNavigate }: StoreConsoleProps) {
  return (
    <section className="card store-identity-card" aria-label="Configured app identity">
      <div className="store-card-heading">
        <div><span className="eyebrow">PROJECT</span><h2>{projectName ?? 'No project selected'}</h2></div>
        <Badge tone={preview ? 'warning' : 'neutral'}>{preview ? 'Example project' : projectName ? 'Local project' : 'No project'}</Badge>
      </div>
      <p>These identifiers come from the saved project settings. They have not been checked against an app or Store account.</p>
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
      <div className="store-card-actions">
        <button type="button" className="button small secondary" onClick={() => onNavigate('settings')}>
          <Icon name="settings" size={15} />Review project settings
        </button>
        <button type="button" className="button small secondary" onClick={() => onNavigate('credentials')}>
          <Icon name="key" size={15} />Review signing &amp; accounts
        </button>
      </div>
    </section>
  );
}

export function StoreConsole(props: StoreConsoleProps) {
  return <div className="store-console">
    <PageHeading eyebrow="WORKSPACE" title="Store Console" description="View the project’s app identifiers and Store account data." />
    <Tabs defaultValue="portfolio">
      <TabsList aria-label="Store console views">
        <TabsTrigger value="portfolio"><Icon name="dashboard" size={16} />Portfolio</TabsTrigger>
        <TabsTrigger value="app-store"><Icon name="apple" size={16} />App Store Connect</TabsTrigger>
        <TabsTrigger value="google-play"><Icon name="play" size={16} />Google Play</TabsTrigger>
      </TabsList>
      <TabsContent value="portfolio">{props.portfolio ?? <Portfolio {...props} />}</TabsContent>
      <TabsContent value="app-store">{props.appStoreConnect ?? <ProviderPlaceholder name="App Store Connect" icon="apple" />}</TabsContent>
      <TabsContent value="google-play">{props.googlePlay ?? <ProviderPlaceholder name="Google Play" icon="play" />}</TabsContent>
    </Tabs>
  </div>;
}
