/**
 * Text prepared for phrase matching. Scammers split words with invisible characters, spread a sentence over
 * table cells or use styled letters; people read right through that, so the checks must too. The original
 * text is kept for the checks that look for the disguise itself.
 */
import { INVISIBLE } from './lookalike';

const JOINING = /[\p{Script=Arabic}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Gurmukhi}\p{Script=Gujarati}\p{Script=Oriya}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Sinhala}\p{Script=Khmer}\p{Script=Myanmar}\p{Script=Mongolian}\p{Script=Syriac}]/u;

/** Lowercase-independent, single-spaced text with plain quotes and no invisible characters. */
export function readable(text: string): string {
  return text
    .normalize('NFKC')
    .replace(INVISIBLE, '')
    .replace(/[\u2018\u2019\u02bc\u00b4`]/g, "'")
    .replace(/[\u201c\u201d]/g, '"')
    .replace(/[\u2010-\u2015]/g, '-')
    .replace(/\s+/g, ' ');
}

/**
 * The text without the invisible characters that ordinary writing needs: joiners in Hindi, Telugu or Persian
 * words and in emoji, direction marks beside right-to-left letters. What is left was put there to hide something.
 */
export function withoutOrdinaryMarks(text: string): string {
  const rtl = /[\p{Script=Arabic}\p{Script=Hebrew}\p{Script=Syriac}\p{Script=Thaana}]/u.test(text);
  let out = text.replace(/[\u200c\u200d]/g, (c, at: number) => {
    const before = text[at - 1] ?? '';
    // Emoji sequences: the character before the joiner is an emoji, a skin tone or a variation selector.
    return JOINING.test(before) || /[\ufe0f\udc00-\udfff\u2600-\u27bf]/.test(before) ? '' : c;
  });
  if (rtl) out = out.replace(/[\u200e\u200f\u061c]/g, '');
  return out;
}

const BLOCKS = 'br,p,div,td,th,li,tr,h1,h2,h3,h4,h5,h6,table,hr,blockquote,section,article,option';

/** Puts a space at every block, so two table cells don't run together into one word. */
export function spaceBlocks(root: Element): void {
  root.querySelectorAll(BLOCKS).forEach((n) => n.before(' '));
}

/** What the sender wrote this time: earlier messages quoted below a reply are left out, forwarded ones are kept. */
export function withoutQuotes(text: string): string {
  return text
    .replace(/\r/g, '')
    .replace(/\n[^\n]{0,20}\bOn [^\n]{6,120}(?:\n[^\n]{0,80})?\bwrote:\s*\n[\s\S]*$/, '\n')
    .split('\n')
    .filter((l) => !/^\s*>/.test(l))
    .join('\n');
}
