/** Fixed copy for alerts. The wording lives in message-templates.ts. */

import { fillTemplate, NOTICE_TEMPLATES } from "./message-templates";

export type NoticeKind = keyof typeof NOTICE_TEMPLATES;

export type NoticeCopy = {
  kind: NoticeKind;
  title: string;
  summary: string;
  body: string;
  href: string;
};

type Blank = Record<string, string>;

/** One template, with the blanks filled. The summary is what the bell shows. */
export function noticeCopy(kind: NoticeKind, blanks: Blank, href?: string): NoticeCopy {
  const template = NOTICE_TEMPLATES[kind];
  return {
    kind,
    title: fillTemplate(template.title, blanks),
    summary: fillTemplate(template.summary, blanks),
    body: fillTemplate(template.body, blanks),
    href: href || template.href,
  };
}

export function noticeTemplateList() {
  return (Object.keys(NOTICE_TEMPLATES) as NoticeKind[]).map((kind) => ({
    id: `notice-${kind}`,
    kind,
    ...NOTICE_TEMPLATES[kind],
  }));
}
