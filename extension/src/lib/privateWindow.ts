import { browser } from 'wxt/browser';

/** In a private window Unmask still checks, but saves nothing: its storage is shared with the normal profile. */
export function isPrivateWindow(): boolean {
  try {
    return Boolean((browser as unknown as { extension?: { inIncognitoContext?: boolean } }).extension?.inIncognitoContext);
  } catch {
    return false;
  }
}
