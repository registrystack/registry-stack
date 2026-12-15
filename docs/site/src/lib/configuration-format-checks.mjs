import formats from '../data/generated/configuration-formats.json' with { type: 'json' };
import docsetsManifest from '../data/generated/docsets.json' with { type: 'json' };
import { docsetHasProduct, selectedDocset } from './docset-products.mjs';

/** @param {string} productId */
export function configurationFormatChecks(productId) {
  const product = formats.products.find((entry) => entry.id === productId);
  if (!product) {
    throw new Error(`the configuration format registry has no formats for ${productId}; run npm run generate`);
  }

  // A docset publishes a product's formats only when it publishes the product.
  const docset = selectedDocset(docsetsManifest, process.env);
  return product.formats.filter(({ docsetProduct }) => docsetProduct === null || docsetHasProduct(docset, docsetProduct));
}
