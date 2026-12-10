import type { AiAnalysisSection } from "@/lib/ai-analysis";

/** Renders AI analysis text split by parseAiAnalysisSections. */
export default function AiSectionList({ sections }: { sections: AiAnalysisSection[] }) {
  return (
    <div className="space-y-5">
      {sections.map((section, index) => (
        <div key={`${section.title}-${index}`}>
          <h3 className="text-sm font-semibold text-slate-100">{section.title}</h3>
          {section.paragraphs.map((paragraph, paragraphIndex) => (
            <p key={paragraphIndex} className="mt-1.5 text-sm leading-6 text-slate-300">
              {paragraph}
            </p>
          ))}
          {section.bullets.length > 0 && (
            <ul className="mt-2 list-disc space-y-1 pl-5 text-sm leading-6 text-slate-300 marker:text-slate-600">
              {section.bullets.map((bullet, bulletIndex) => (
                <li key={bulletIndex}>{bullet}</li>
              ))}
            </ul>
          )}
        </div>
      ))}
    </div>
  );
}
