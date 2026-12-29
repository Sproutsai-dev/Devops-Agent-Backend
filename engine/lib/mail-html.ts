/** The HTML part of the console's mails. Plain tables and inline styles, because mail programs read little else. */

const esc = (text: string) => text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

const COLORS: Record<string, string> = { down: "#b42318", restarting: "#b42318", critical: "#b42318", degraded: "#b54708", warning: "#b54708", approval: "#175cd3" };

export type MailCard = { badge: string; title: string; rows: [string, string][] };

/** One mail: a headline, a line of introduction, one card per item, and a button. */
export function mailHtml(input: { headline: string; intro: string; cards: MailCard[]; button?: { label: string; url: string }; footer: string }) {
  const cards = input.cards
    .map((card) => {
      const color = COLORS[card.badge.toLowerCase()] || "#475467";
      const rows = card.rows
        .filter(([, value]) => value)
        .map(([label, value]) => `<tr><td style="padding:4px 12px 4px 0;color:#667085;font-size:13px;vertical-align:top;white-space:nowrap;">${esc(label)}</td><td style="padding:4px 0;font-size:14px;color:#1d2939;word-break:break-word;">${esc(value).replace(/\n/g, "<br>")}</td></tr>`)
        .join("");
      return `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin:0 0 14px;border:1px solid #eaecf0;border-left:4px solid ${color};border-radius:6px;"><tr><td style="padding:14px 16px;"><span style="display:inline-block;background:${color};color:#ffffff;font-size:12px;font-weight:bold;padding:2px 8px;border-radius:4px;">${esc(card.badge)}</span><div style="margin:8px 0 6px;font-size:16px;font-weight:bold;color:#101828;">${esc(card.title)}</div><table role="presentation" cellpadding="0" cellspacing="0">${rows}</table></td></tr></table>`;
    })
    .join("");
  const button = input.button?.url
    ? `<p style="margin:18px 0;"><a href="${esc(input.button.url)}" style="display:inline-block;background:#1c1a16;color:#ffffff;text-decoration:none;font-size:14px;font-weight:bold;padding:10px 18px;border-radius:6px;">${esc(input.button.label)}</a></p>`
    : "";
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"></head><body style="margin:0;padding:0;background:#f5f4f0;"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f5f4f0;"><tr><td align="center" style="padding:24px 12px;"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:600px;background:#ffffff;border-radius:8px;font-family:-apple-system,'Segoe UI',Arial,sans-serif;"><tr><td style="padding:24px;"><div style="font-size:12px;letter-spacing:1px;color:#667085;">SPROUTS OPS STUDIO</div><h1 style="margin:6px 0 8px;font-size:20px;line-height:1.3;color:#101828;">${esc(input.headline)}</h1><p style="margin:0 0 18px;font-size:14px;line-height:1.5;color:#475467;">${esc(input.intro)}</p>${cards}${button}<p style="margin:18px 0 0;font-size:12px;line-height:1.5;color:#667085;">${esc(input.footer)}</p></td></tr></table></td></tr></table></body></html>`;
}

/** The same mail as plain text. */
export function mailText(input: Parameters<typeof mailHtml>[0]) {
  return [
    input.headline,
    input.intro,
    ...input.cards.map((card) => [`[${card.badge}] ${card.title}`, ...card.rows.filter(([, value]) => value).map(([label, value]) => `  ${label}: ${value.replace(/\n/g, "\n    ")}`)].join("\n")),
    input.button?.url ? `${input.button.label}: ${input.button.url}` : "",
    input.footer,
  ]
    .filter(Boolean)
    .join("\n\n");
}
