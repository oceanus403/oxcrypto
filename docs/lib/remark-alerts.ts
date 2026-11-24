type Node = { type: string; value?: string; children?: Node[] };

const calloutTypes = {
  NOTE: 'info',
  TIP: 'idea',
  IMPORTANT: 'info',
  WARNING: 'warning',
  CAUTION: 'error',
} as const;

const marker = /^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*/;

/** Render GitHub alert blockquotes (`> [!NOTE]`) as Fumadocs callouts. */
export function remarkAlerts() {
  return (tree: Node) => walk(tree);
}

function walk(node: Node) {
  node.children?.forEach((child, i, children) => {
    children[i] = toCallout(child) ?? child;
    walk(children[i]);
  });
}

function toCallout(quote: Node) {
  const paragraph = quote.type === 'blockquote' ? quote.children?.[0] : undefined;
  const text = paragraph?.type === 'paragraph' ? paragraph.children?.[0] : undefined;
  const match = text?.type === 'text' ? marker.exec(text.value ?? '') : null;
  if (!paragraph || !text || !match) return;
  const kind = match[1] as keyof typeof calloutTypes;
  text.value = text.value!.slice(match[0].length);
  if (!text.value) paragraph.children!.shift();
  if (!paragraph.children!.length) quote.children!.shift();
  return {
    type: 'mdxJsxFlowElement',
    name: 'Callout',
    attributes: [
      { type: 'mdxJsxAttribute', name: 'type', value: calloutTypes[kind] },
      { type: 'mdxJsxAttribute', name: 'title', value: kind[0] + kind.slice(1).toLowerCase() },
    ],
    children: quote.children,
  } as Node;
}
