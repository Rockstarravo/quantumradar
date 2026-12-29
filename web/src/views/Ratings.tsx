import { authorities, type Assessment, type Authority, type Finding, type QuoteText, type Rating } from "../api";
import { ratingLabel, ratingText } from "../labels";
import { factLabel, longDate } from "../priority";
import { Inline, List, Quote, RatingBadge, Stack, Text } from "../ui";

// The rules quote four publishers; the console names them as people know them.
const authorityNames: Record<Authority, string> = { NIST: "NIST", IETF: "IETF", BSI: "BSI", NCSC: "UK NCSC" };

export function authorityName(a: string): string {
  return authorityNames[a as Authority] ?? a;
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
    return <RatingBadge rating={a.classical} source={authorityName(a.headlineAuthority)} />;
  }
  if (ratings.length === 0) {
    return (
      <RatingBadge rating="none" help={ratingText.notRatedHelp}>
        {ratingText.notRated}
      </RatingBadge>
    );
  }
  const missing = needs(ratings.flatMap((r) => r.missingFacts ?? []));
  return <RatingBadge rating="unknown" help={missing ? ratingText.needsFact(missing) : ratingText.cannotRate} />;
}

function badgeText(name: string, r: Rating | undefined, headline: boolean): string {
  if (!r) return ratingText.notCovered(name);
  if (r.classical === "unknown") return ratingText.cannotTell(name, needs(r.missingFacts));
  return ratingText.says(name, ratingLabel(r.classical), headline);
}

// SourceQuote shows a source's own words and where they come from.
function SourceQuote({ q }: { q: QuoteText }) {
  return (
    <Quote words={q.quote}>
      <Text tone="muted">{`${q.title} (${q.category}${q.status === "final" ? "" : `, ${q.status}`}), ${q.section}`}</Text>
      {/* The loader keeps each URL on its authority's own hosts; the link is
          still drawn only for https, so no other scheme can reach a reader. */}
      {q.url.startsWith("https://") && (
        <a href={q.url} target="_blank" rel="noopener noreferrer">
          {ratingText.readSource}
        </a>
      )}
      {q.note && <Text tone="muted">{q.note}</Text>}
    </Quote>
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
      {basis && <SourceQuote q={basis} />}
      {support.length > 0 && (
        <>
          <Text>{ratingText.supportedBy}</Text>
          {support.map(({ id, q }) => (
            <SourceQuote key={id} q={q} />
          ))}
        </>
      )}
      {r.until && (
        <>
          <Text>{ratingText.until(longDate(r.until.date))}</Text>
          {until && <SourceQuote q={until} />}
          <Text tone="muted">{ratingText.untilHelp}</Text>
        </>
      )}
      {r.note && <Text>{r.note}</Text>}
      {ids.some((id) => !quotes[id]) && <Text tone="muted">{ratingText.quoteLater}</Text>}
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
      <Inline>
        <span>{ratingText.headline}</span>
        <RatingCell assessment={a} />
      </Inline>
      {!a.headlineAuthority && ratings.length > 0 && <Text>{ratingText.noHeadline}</Text>}
      <List
        label={ratingText.bySource}
        items={authorities.map((auth) => {
          const r = ratings.find((x) => x.authority === auth);
          const name = authorityName(auth);
          return {
            key: auth,
            body: (
              <Stack gap="2">
                <div>
                  <RatingBadge rating={r ? r.classical : "none"}>{badgeText(name, r, a.headlineAuthority === auth)}</RatingBadge>
                </div>
                {r ? <Why rating={r} quotes={quotes} /> : <Text tone="muted">{ratingText.doesNotRate(name)}</Text>}
              </Stack>
            ),
          };
        })}
      />
    </>
  );
}
