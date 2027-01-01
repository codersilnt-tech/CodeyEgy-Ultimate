# Sources and coverage model

CodyEgy distinguishes three states:

- `not_checked`: the tool generated a link; it did not query or verify the source.
- `not_configured`: an optional API integration needs a user-provided credential.
- A provider-specific result: returned by a configured API and should be interpreted under that provider's documentation.

## Public search sources

The current OSINT helper creates links for Google, Bing, DuckDuckGo, and Brave Search. Username searches also include public search routes for GitHub, Reddit, Instagram-indexed pages, TikTok-indexed pages, X, YouTube, Twitch, Pinterest, and Medium. These links are not evidence that a matching account exists or that it belongs to the subject.

## Breach exposure

The optional Have I Been Pwned integration uses its official API and requires an API key supplied by the user through `HIBP_API_KEY`. CodyEgy does not crawl illicit marketplaces, retrieve stolen password lists, or expose credentials. A provider's results only cover the datasets and records that provider knows about.

## Phone metadata

When `phonenumbers` is installed, CodyEgy can parse numbering-plan metadata such as possible/valid format, region, and country calling code. It cannot identify the subscriber, current owner, or live location.

## Adding providers

Add a provider only when it has a documented, permitted API or public search endpoint. Document authentication, rate limits, terms, data retention, and exactly what `status` means. Never label a source as searched when only a link was generated.
