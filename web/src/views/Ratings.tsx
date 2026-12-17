import { authorities, type Assessment, type Authority, type Finding, type QuoteText, type Rating } from "../api";
import { factLabel, longDate } from "../priority";

// The rules quote four publishers; the console names them as people know them.
const authorityNames: Record<Authority, string> = { NIST: "NIST", IETF: "IETF", BSI: "BSI", NCSC: "UK NCSC" };

export function authorityName(a: string): string {
  return authorityNames[a as Authority] ?? a;
}

const words: Record<string, string> = {
  broken: "Broken",
  disallowed: "Disallowed",
  deprecated: "Deprecated",
  acceptable: "Acceptable",
  unknown: "Can't tell",
};

// ratingWord is a rating in one word, as a badge shows it.
export function ratingWord(c: string): string {
  return words[c] ?? c;
}

function needs(facts: string[] | undefined): string {
  return [...new Set(facts ?? [])].map(factLabel).join(", ");
}

// RatingCell shows a finding's headline rating and the source that set it.
// A finding no source rates, or one whose sources need a fact to rate it,
// says so rather than look acceptable.
export function RatingCell({ assessment: a }: { assessment: Assessment }) {
  const ratings = a.ratings ?? [];
  if (a.headlineAuthority) {
    return <span className={`rating rating-${a.classical}`}>{`${ratingWord(a.classical)} · ${authorityName(a.headlineAuthority)}`}</span>;
  }
  if (ratings.length === 0) {
    return (
      <span className="rating rating-none" title="No source used by the rules rates it.">
        Not rated
      </span>
    );
  }
  const missing = needs(ratings.flatMap((r) => r.missingFacts ?? []));
  return (
    <span
      className="rating rating-unknown"
      title={missing ? `A source covers it but needs ${missing}.` : "A source covers it but cannot rate it from what is known."}
    >
      {ratingWord("unknown")}
    </span>
  );
}

function badgeText(name: string, r: Rating | undefined, headline: boolean): string {
  if (!r) return `${name}: Not covered`;
  if (r.classical === "unknown") {
    const missing = needs(r.missingFacts);
    return missing ? `${name}: Can't tell: needs ${missing}` : `${name}: Can't tell`;
  }
  return `${name}: ${ratingWord(r.classical)}${headline ? " · sets the headline" : ""}`;
}

// Quote shows a source's own words and where they come from.
function Quote({ q }: { q: QuoteText }) {
  return (
    <div className="quote">
      <blockquote>{q.quote}</blockquote>
      <p className="muted">
        {`${q.title} (${q.category}${q.status === "final" ? "" : `, ${q.status}`}), ${q.section}`}
        {/* The loader keeps each URL on its authority's own hosts; the link is
            still drawn only for https, so no other scheme can reach a reader. */}
        {q.url.startsWith("https://") && (
          <>
            {" "}
            <a href={q.url} target="_blank" rel="noopener noreferrer">
              Read the source
            </a>
          </>
        )}
      </p>
      {q.note && <p className="muted">{q.note}</p>}
    </div>
  );
}

// Why explains one source's rating with the quotes it rests on. Quote text
// comes from the ruleset the finding was ranked with; while that ruleset is
// gone the finding waits to be ranked again, and the text with it.
function Why({ rating: r, quotes }: { rating: Rating; quotes: Record<string, QuoteText> }) {
  const ids = [r.basis, ...(r.support ?? []), ...(r.until ? [r.until.quote] : [])];
  const basis = quotes[r.basis];
  const support = (r.support ?? []).flatMap((id) => (quotes[id] ? [{ id, q: quotes[id] }] : []));
  const until = r.until ? quotes[r.until.quote] : undefined;
  return (
    <>
      {basis && <Quote q={basis} />}
      {support.length > 0 && (
        <>
          <p>Supported by</p>
          {support.map(({ id, q }) => (
            <Quote key={id} q={q} />
          ))}
        </>
      )}
      {r.until && (
        <>
          <p>{`Date set by the source: ${longDate(r.until.date)}`}</p>
          {until && <Quote q={until} />}
          <p className="muted">Shown for planning. It does not change the rating.</p>
        </>
      )}
      {r.note && <p>{r.note}</p>}
      {ids.some((id) => !quotes[id]) && <p className="muted">The quoted text returns once this finding is ranked again.</p>}
    </>
  );
}

// RatingDetails shows one badge per source in tie-break order, marks the
// one that set the headline, and says why under each.
export function RatingDetails({ finding: f, assessment: a }: { finding: Finding; assessment: Assessment }) {
  const ratings = a.ratings ?? [];
  const quotes = f.quotes ?? {};
  return (
    <>
      <p>
        Headline: <RatingCell assessment={a} />
      </p>
      {!a.headlineAuthority && ratings.length > 0 && <p>No source gives a known rating, so the headline is not known.</p>}
      <ul className="source-badges" aria-label="Rating by source">
        {authorities.map((auth) => {
          const r = ratings.find((x) => x.authority === auth);
          const headline = r !== undefined && a.headlineAuthority === auth;
          const name = authorityName(auth);
          return (
            <li key={auth}>
              <span className={`source-badge rating-${r ? r.classical : "none"}${headline ? " headline" : ""}`}>{badgeText(name, r, headline)}</span>
              {r ? <Why rating={r} quotes={quotes} /> : <p className="muted">{`${name} does not rate it.`}</p>}
            </li>
          );
        })}
      </ul>
    </>
  );
}
