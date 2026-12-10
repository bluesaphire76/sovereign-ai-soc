/**
 * Splits the free-text AI triage analysis stored on an incident
 * ("1. Event type", "2. Actual severity", ... "7. Short executive summary")
 * into titled sections with paragraphs and bullet items.
 */

export type AiAnalysisSection = {
  title: string;
  paragraphs: string[];
  bullets: string[];
};

const BULLET_PATTERN = /^\s*(?:[-*•]|\d+[.)])\s+/;
const NUMBERED_PATTERN = /^(\d+)[.)]\s+(.+)$/;
const KNOWN_INLINE_HEADINGS =
  /^(short executive summary|executive summary|actual severity|business risk|recommended checks|suggested remediation|recommended actions|event type|likely mitre att&ck mapping)\s*:\s*(.+)$/i;

function cleanText(value: string) {
  return value
    .replace(/\*\*(.+?)\*\*/g, "$1")
    .replace(/`([^`]+)`/g, "$1")
    .trim();
}

function headingFromLine(line: string): string | null {
  const trimmed = line.trim();
  if (!trimmed || trimmed.length > 70) return null;

  const markdown = trimmed.match(/^#{1,4}\s+(.+?)\s*:?$/);
  if (markdown) return cleanText(markdown[1]);

  const bold = trimmed.match(/^\*\*(.+?)\*\*\s*:?$/);
  if (bold) return cleanText(bold[1]);

  const colon = trimmed.match(/^([A-Z][A-Za-z0-9 &/()'_-]{2,60}):$/);
  if (colon) return cleanText(colon[1]);

  return null;
}

function looksLikeTitle(value: string) {
  return (
    value.length <= 60 &&
    /^[A-Z]/.test(value) &&
    !/[.!?]$/.test(value) &&
    value.split(/\s+/).length <= 6
  );
}

export function parseAiAnalysisSections(value: string | null | undefined): AiAnalysisSection[] {
  const text = (value ?? "").replace(/\r\n/g, "\n").trim();
  if (!text) return [];

  const sections: AiAnalysisSection[] = [];
  let lastHeadingNumber = 0;
  let lastListNumber = 0;

  const startSection = (title: string, paragraphs: string[] = []) => {
    sections.push({ title, paragraphs, bullets: [] });
    lastListNumber = 0;
  };

  for (const rawLine of text.split("\n")) {
    const line = rawLine.trim();
    if (!line) continue;

    // Section headings are numbered in sequence ("1. Event type", "2. Actual
    // severity"). A numbered list inside a section has its own sequence, so a
    // line that continues that list, or does not move the section number
    // forward, is a list item.
    const numbered = line.match(NUMBERED_PATTERN);
    if (numbered) {
      const number = Number(numbered[1]);
      const title = numbered[2].trim().replace(/:$/, "");
      const continuesList = lastListNumber > 0 && number === lastListNumber + 1;

      if (!continuesList && number > lastHeadingNumber && looksLikeTitle(title)) {
        lastHeadingNumber = number;
        startSection(cleanText(title));
        continue;
      }

      lastListNumber = number;
    }

    const heading = headingFromLine(line);
    if (heading) {
      startSection(heading);
      continue;
    }

    const inline = line.match(KNOWN_INLINE_HEADINGS);
    if (inline) {
      startSection(cleanText(inline[1]), [cleanText(inline[2])]);
      continue;
    }

    if (sections.length === 0) startSection("Analysis");
    const section = sections[sections.length - 1];

    if (BULLET_PATTERN.test(line)) {
      section.bullets.push(cleanText(line.replace(BULLET_PATTERN, "")));
    } else {
      section.paragraphs.push(cleanText(line));
    }
  }

  return sections.filter((section) => section.paragraphs.length > 0 || section.bullets.length > 0);
}

export function findAiSection(
  sections: AiAnalysisSection[],
  ...names: string[]
): AiAnalysisSection | undefined {
  const wanted = names.map((name) => name.toLowerCase());
  return sections.find((section) => {
    const title = section.title.toLowerCase();
    return wanted.some((name) => title.includes(name));
  });
}

export function sectionText(section: AiAnalysisSection | undefined): string {
  if (!section) return "";
  return [...section.paragraphs, ...section.bullets].join(" ").trim();
}

export function firstSentence(value: string | null | undefined): string {
  const text = (value ?? "").trim();
  if (!text) return "";
  const match = text.match(/^(.+?[.!?])(\s|$)/);
  return (match ? match[1] : text).trim();
}
