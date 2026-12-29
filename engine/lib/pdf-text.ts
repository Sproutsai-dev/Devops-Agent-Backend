import { extractText, getDocumentProxy } from "unpdf";

/** The words in a PDF. A scan with no text layer comes back empty. */
export async function pdfText(bytes: Uint8Array) {
  const pdf = await getDocumentProxy(bytes);
  const extracted = await extractText(pdf, { mergePages: true });
  const text = Array.isArray(extracted.text) ? extracted.text.join("\n\n") : extracted.text;
  return text.replace(/\u0000/g, "").trim();
}
