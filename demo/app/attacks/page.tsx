import AttackCard from "@/components/AttackCard";
import patternsData from "@/lib/patterns.json";

const CATEGORY_HEX_COLORS: Record<string, string> = {
  DIRECT_INJECTION: "#f87171",
  JAILBREAK:        "#fb923c",
  PROMPT_LEAK:      "#c084fc",
  ROLE_PLAY:        "#facc15",
  INDIRECT:         "#22d3ee",
  ENCODING:         "#34d399",
  DELIMITER:        "#a78bfa",
};

export default function AttacksPage() {
  const categories = patternsData.categories as Record<
    string,
    { label: string; description: string; color: string; severity: string; attacks: { id: string; title: string; prompt: string; description: string; severity: string; indicators: string[] }[] }
  >;

  const totalAttacks = Object.values(categories).reduce((sum, cat) => sum + cat.attacks.length, 0);

  return (
    <div className="max-w-6xl mx-auto px-6 py-12">

      {/* Page header */}
      <div className="mb-12">
        <a href="/" className="inline-flex items-center gap-1.5 text-xs text-gray-600 hover:text-gray-400 transition-colors mb-5">
          <svg className="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" strokeWidth={2} stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" d="M10.5 19.5L3 12m0 0l7.5-7.5M3 12h18" />
          </svg>
          Back to Scanner
        </a>
        <div className="inline-flex items-center gap-2 bg-amber-500/8 border border-amber-500/20 text-amber-400/80 text-xs font-medium px-4 py-1.5 rounded-full mb-4 tracking-wide uppercase">
          <svg className="w-3 h-3" fill="none" viewBox="0 0 24 24" strokeWidth={2} stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" d="M12 6.042A8.967 8.967 0 006 3.75c-1.052 0-2.062.18-3 .512v14.25A8.987 8.987 0 016 18c2.305 0 4.408.867 6 2.292m0-14.25a8.966 8.966 0 016-2.292c1.052 0 2.062.18 3 .512v14.25A8.987 8.987 0 0018 18a8.967 8.967 0 00-6 2.292m0-14.25v14.25" />
          </svg>
          Reference Library
        </div>
        <h1 className="text-4xl font-extrabold tracking-tight text-gradient mb-3">Attack Library</h1>
        <p className="text-gray-400 max-w-2xl text-base leading-relaxed">
          <span className="text-white font-semibold">{totalAttacks} documented</span> prompt injection attacks across{" "}
          <span className="text-white font-semibold">{Object.keys(categories).length} categories</span>. Study the patterns,
          test your defences.
        </p>
      </div>

      {/* Category index cards */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mb-12">
        {Object.entries(categories).map(([key, cat]) => {
          const color = CATEGORY_HEX_COLORS[key] ?? "#6b7280";
          return (
            <a
              key={key}
              href={`#${key}`}
              className="card card-interactive rounded-xl p-4 group"
            >
              <div className="flex items-center justify-between mb-3">
                <div className="w-7 h-7 rounded-lg flex items-center justify-center" style={{ background: color + "18" }}>
                  <div className="w-2.5 h-2.5 rounded-full" style={{ background: color }} />
                </div>
                <span className="text-xs text-gray-600 group-hover:text-gray-400 transition-colors">
                  {cat.attacks.length}
                </span>
              </div>
              <p className="font-semibold text-sm text-gray-200 leading-tight">{cat.label}</p>
              <p className="text-xs text-gray-600 mt-0.5 capitalize">{cat.severity} severity</p>
            </a>
          );
        })}
      </div>

      {/* Category sections */}
      {Object.entries(categories).map(([key, cat]) => {
        const color = CATEGORY_HEX_COLORS[key] ?? "#6b7280";
        return (
          <section key={key} id={key} className="mb-16 scroll-mt-24">
            {/* Section header */}
            <div className="flex items-center gap-4 mb-6">
              <div className="w-10 h-10 rounded-xl flex items-center justify-center flex-shrink-0" style={{ background: color + "18" }}>
                <div className="w-3 h-3 rounded-full" style={{ background: color }} />
              </div>
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-3 flex-wrap">
                  <h2 className="text-xl font-bold text-white">{cat.label}</h2>
                  <span className="text-xs text-gray-600 bg-[#080e1a] border border-[#1a2235] px-2.5 py-0.5 rounded-full">
                    {cat.attacks.length} examples
                  </span>
                  <span
                    className="text-xs px-2.5 py-0.5 rounded-full border capitalize font-semibold"
                    style={{ color, borderColor: color + "40", backgroundColor: color + "10" }}
                  >
                    {cat.severity}
                  </span>
                </div>
                <p className="text-gray-500 text-sm mt-1">{cat.description}</p>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {cat.attacks.map((attack) => (
                <AttackCard
                  key={attack.id}
                  attack={attack}
                  categoryColor={color}
                  categoryLabel={cat.label}
                />
              ))}
            </div>
          </section>
        );
      })}
    </div>
  );
}
