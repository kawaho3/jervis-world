import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { Batch04ControlPage } from './Batch04ControlPage';

describe('initial Batch 04 feature', () => {
  it('opens the importer directly and selects its accessible tab', () => {
    const html = renderToStaticMarkup(<Batch04ControlPage initialFeature="R38-F19" />);
    expect(html).toMatch(/id="tab-R38-F19"[^>]*aria-selected="true"/);
    expect(html).toContain('Import and review');
  });

  it('keeps the SDK tab as the default for the existing control page', () => {
    const html = renderToStaticMarkup(<Batch04ControlPage />);
    expect(html).toMatch(/id="tab-R38-F16"[^>]*aria-selected="true"/);
    expect(html).not.toContain('Import and review');
  });
});
