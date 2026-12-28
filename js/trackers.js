// Well-known addresses for advertising and tracking. We wrote this short list ourselves, so it needs
// no licence. It is not complete. The country is where the company sits, not where the server is.
export const LIST_DATE = 'December 2026';

const COMPANIES = [
  ['Google', 'USA', 'doubleclick.net googlesyndication.com googleadservices.com google-analytics.com googletagmanager.com googletagservices.com admob.com app-measurement.com crashlytics.com'],
  ['Meta (Facebook)', 'USA', 'connect.facebook.net graph.facebook.com atdmt.com'],
  ['Amazon', 'USA', 'amazon-adsystem.com'],
  ['Microsoft', 'USA', 'clarity.ms bat.bing.com ads.microsoft.com adnxs.com telemetry.microsoft.com events.data.microsoft.com'],
  ['Adobe', 'USA', 'demdex.net omtrdc.net everesttech.net 2o7.net'],
  ['TikTok (ByteDance)', 'China', 'analytics.tiktok.com ads.tiktok.com'],
  ['Criteo', 'France', 'criteo.com criteo.net'],
  ['Yandex', 'Russia', 'mc.yandex.ru an.yandex.ru appmetrica.yandex.net'],
  ['The Trade Desk', 'USA', 'adsrvr.org'],
  ['Magnite', 'USA', 'rubiconproject.com'],
  ['PubMatic', 'USA', 'pubmatic.com'],
  ['Comscore', 'USA', 'scorecardresearch.com'],
  ['Taboola', 'USA', 'taboola.com'],
  ['Outbrain', 'USA', 'outbrain.com'],
  ['Hotjar', 'Malta', 'hotjar.com hotjar.io'],
  ['AppsFlyer', 'Israel', 'appsflyer.com appsflyersdk.com'],
  ['Adjust', 'Germany', 'adjust.com'],
  ['Branch', 'USA', 'branch.io'],
  ['Mixpanel', 'USA', 'mixpanel.com'],
  ['Amplitude', 'USA', 'amplitude.com'],
  ['Segment (Twilio)', 'USA', 'segment.io segment.com'],
  ['Quantcast', 'USA', 'quantserve.com'],
  ['Unity', 'USA', 'unityads.unity3d.com'],
  ['AppLovin', 'USA', 'applovin.com applvn.com'],
];
const byDomain = new Map(COMPANIES.flatMap(([company, country, domains]) => domains.split(' ').map(domain => [domain, { company, country }])));

// "stats.g.doubleclick.net" belongs to "doubleclick.net". "notdoubleclick.net" does not.
export function findTracker(name) {
  const labels = (name ?? '').toLowerCase().split('.');
  for (let i = 0; i < labels.length - 1; i++) {
    const found = byDomain.get(labels.slice(i).join('.'));
    if (found) return found;
  }
  return null;
}
