import { llms, loader } from 'fumadocs-core/source';
import { docsRoute } from './shared';
import { defineDocs } from 'fumadocs-mdx/macro';
import { metaSchema, pageSchema } from 'fumadocs-core/source/schema';
import { applyMdxPreset } from 'fumadocs-mdx/config';
import { remarkAlerts } from './remark-alerts';

const docs = defineDocs({
  dir: 'content/docs',
  docs: {
    schema: pageSchema,
    mdxOptions: applyMdxPreset({ remarkPlugins: [remarkAlerts] }),
    postprocess: {
      includeProcessedMarkdown: true,
    },
  },
  meta: {
    schema: metaSchema,
  },
});

// See https://fumadocs.dev/docs/headless/source-api for more info
export const source = loader({
  baseUrl: docsRoute,
  source: docs.toFumadocsSource(),
  plugins: [],
});

const basePath = process.env.NEXT_PUBLIC_BASE_PATH ?? '';

export const docsLlms = llms(source, {
  renderPage: async (page) => `# ${page.data.title} (${basePath}${page.url})

${await page.data.getText('processed')}`,
  // link to the files under `/llms.mdx`
  renderUrl: (item) =>
    item.url.startsWith('/')
      ? `${basePath}${/^\/.*\.(md|txt)$/.test(item.url) ? '/llms.mdx' : ''}${item.url}`
      : item.url,
});
