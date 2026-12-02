import type { ReactNode } from 'react';
import { localeRequirements } from '../catalog.ts';
import type { Catalog } from '../types.ts';
import { Badge, EmptyState, PageHeading, SectionHeading } from '../components/Common.tsx';
import { Icon } from '../components/Icon.tsx';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../ui/index.ts';

export function Metadata({ catalog, children, textEditor, imageEditor }: { catalog: Catalog | null; children: ReactNode; textEditor: ReactNode; imageEditor: ReactNode }) {
  const rules = catalog?.metadata;
  const groups = localeRequirements(rules);
  const limits = rules ? Object.entries(rules.textLimits) : [];
  const textFiles = groups.reduce((total, group) => total + group.files.length, 0);
  const imageFiles = rules ? rules.maxFiles : null;
  const requirementCard = <section className="card listing-requirements">
    <SectionHeading title="Locale content requirements" description="Format guidance from the core, not a review of your metadata files."><Badge>Format guidance only</Badge></SectionHeading>
    {groups.length ? groups.map(({ platform, files }) => <div className="metadata-platform" key={platform}><h3>{platform === 'android' ? 'Android' : platform === 'ios' ? 'iOS' : platform}</h3><ul className="metadata-requirements">{files.map((name) => <li key={name}><Icon name="metadata" size={17} /><span>{name}</span><Badge>Required text</Badge></li>)}</ul></div>) : <EmptyState compact icon="metadata" title="No metadata requirements loaded" description="The native catalogue provides exact locale-file names and content limits." />}
    {limits.length > 0 && <dl className="limit-list">{limits.map(([name, value]) => <div key={name}><dt>{name}</dt><dd>{value} characters</dd></div>)}</dl>}
    {rules && <><dl className="limit-list"><div><dt>Android release notes</dt><dd>{rules.androidReleaseNoteLimit} characters</dd></div><div><dt>Maximum file size</dt><dd>{(rules.maxFileBytes / 1024 / 1024).toLocaleString()} MiB</dd></div><div><dt>Maximum files</dt><dd>{rules.maxFiles.toLocaleString()}</dd></div><div><dt>Maximum archive size</dt><dd>{(rules.maxArchiveBytes / 1024 / 1024).toLocaleString()} MiB</dd></div></dl><p className="metadata-suffixes">Supported suffixes: {rules.supportedSuffixes.join(', ')}. Format rules only; no files were inspected.</p></>}
  </section>;
  return <>
    <PageHeading eyebrow="STORE LISTING" title="Write your Store listing" description="Edit your app’s Store text and images for each language. Changes are saved to your project only; nothing is sent to a Store from here.">
      <div className="heading-badges"><Badge>Local files only</Badge><Badge>No Store upload</Badge></div>
    </PageHeading>
    <div className="listing-summary" aria-label="Store listing reference">
      <div className="listing-stat"><span>Platforms</span><strong>{groups.length || '—'}</strong></div>
      <div className="listing-stat"><span>Required text files</span><strong>{groups.length ? textFiles : '—'}</strong></div>
      <div className="listing-stat"><span>Text limits</span><strong>{limits.length || '—'}</strong></div>
      <div className="listing-stat"><span>Max image files</span><strong>{imageFiles ?? '—'}</strong></div>
      <span className="listing-summary-note"><Icon name="shield" size={15} />Drafts and local files only</span>
    </div>
    <Tabs defaultValue="text" className="listing-tabs">
      <TabsList aria-label="Store listing sections">
        <TabsTrigger value="text">Store text</TabsTrigger>
        <TabsTrigger value="images">Screenshots &amp; images</TabsTrigger>
        <TabsTrigger value="settings">Locale settings</TabsTrigger>
        <TabsTrigger value="requirements">Requirements</TabsTrigger>
      </TabsList>
      <TabsContent value="text">{textEditor}</TabsContent>
      <TabsContent value="images">{imageEditor}</TabsContent>
      <TabsContent value="settings">{children}</TabsContent>
      <TabsContent value="requirements">{requirementCard}</TabsContent>
    </Tabs>
  </>;
}
