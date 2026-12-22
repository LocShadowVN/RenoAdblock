/// Curated offline starter protection list shipped inside RenoAdblock so ad-blocking,
/// tracker blocking, surrogate redirects, URL parameter stripping, scriptlets, and cosmetic
/// filtering work immediately even before online lists (EasyList, EasyPrivacy, AdGuard) download.
pub const BUILTIN_STARTER_RULES: &str = r#"! Title: RenoAdblock Built-in Starter Shield v1.0
! Description: Offline baseline rules for ads, trackers, surrogates, telemetry, miners, and cosmetic hiding

! === Surrogate Redirects (Anti-Adblock Safe Defusers) ===
||pagead2.googlesyndication.com/pagead/js/adsbygoogle.js$script,redirect=googlesyndication-adsbygoogle
||google-analytics.com/analytics.js$script,redirect=google-analytics-analytics
||ssl.google-analytics.com/ga.js$script,redirect=google-analytics-ga
||googletagmanager.com/gtm.js$script,redirect=googletagmanager-gtm
||sb.scorecardresearch.com/beacon.js$script,redirect=scorecardresearch-beacon
||c.amazon-adsystem.com/aax2/apstag.js$script,redirect=amazon-apstag
||imasdk.googleapis.com/js/sdkloader/ima3.js$script,redirect=google-ima3
||static.doubleclick.net/instream/ad_status.js$script,redirect=doubleclick-instream-ad-status

! === Major Ad Networks ===
||doubleclick.net^
||googlesyndication.com^
||googleadservices.com^
||adservice.google.com^
||tpc.googlesyndication.com^
||securepubads.g.doubleclick.net^
||adnxs.com^
||adsrvr.org^
||amazon-adsystem.com^
||criteo.com^
||criteo.net^
||outbrain.com^
||taboola.com^
||mgid.com^
||revcontent.com^
||pubmatic.com^
||rubiconproject.com^
||openx.net^
||casalemedia.com^
||smartadserver.com^
||adform.net^
||adroll.com^
||media.net^
||yieldmo.com^
||sharethrough.com^
||indexww.com^
||triplelift.com^
||33across.com^
||lijit.com^
||sovrn.com^
||bidswitch.net^
||moatads.com^
||serving-sys.com^
||popads.net^
||popcash.net^
||propellerads.com^
||exoclick.com^
||juicyads.com^
||trafficjunky.net^
||ads.yahoo.com^
||adcolony.com^
||applovin.com^
||unityads.unity3d.com^
||vungle.com^
||ironsrc.com^
||chartboost.com^
||inmobi.com^
||flurry.com^
||tapjoy.com^
||admob.com^
||ads.pubmatic.com^
||ads.twitter.com^
||ads-api.twitter.com^
||ads.tiktok.com^
||ads.linkedin.com^
||ads.pinterest.com^
||ads.reddit.com^
||advertising.com^
||adtech.de^
||adtechus.com^
||turn.com^
||mathtag.com^
||mediaplex.com^
||zedo.com^
||undertone.com^
||gumgum.com^
||teads.tv^
||spotxchange.com^
||springserve.com^
||stickyadstv.com^
||aniview.com^
||connatix.com^
||primis.tech^

! === Regional & Vietnamese Ad Networks ===
||admicro.vn^
||adtima.vn^
||eclick.vn^
||ants.vn^
||novanet.vn^
||ambientdigitalgroup.com^
||adskeeper.co.uk^
||adskeeper.com^
||yadro.ru^
||an.yandex.ru^

! === Web Analytics, Trackers & Telemetry ===
||google-analytics.com^
||ssl.google-analytics.com^
||analytics.google.com^
||googletagmanager.com^
||connect.facebook.net/signals/$third-party
||pixel.facebook.com^
||an.facebook.com^
||analytics.tiktok.com^
||log-va.tiktokv.com^
||bat.bing.com^
||clarity.ms^
||hotjar.com^
||hotjar.io^
||fullstory.com^
||mixpanel.com^
||api.mixpanel.com^
||segment.io^
||api.segment.io^
||cdn.segment.com^
||amplitude.com^
||api2.amplitude.com^
||heapanalytics.com^
||kissmetrics.com^
||newrelic.com^
||bam.nr-data.net^
||js-agent.newrelic.com^
||scorecardresearch.com^
||quantserve.com^
||pixel.quantserve.com^
||omtrdc.net^
||2o7.net^
||demdex.net^
||adobedtm.com^
||bluekai.com^
||krxd.net^
||exelator.com^
||eyeota.net^
||tapad.com^
||rlcdn.com^
||crwdcntrl.net^
||chartbeat.com^
||chartbeat.net^
||parsely.com^
||crazyegg.com^
||mouseflow.com^
||luckyorange.com^
||inspectlet.com^
||logrocket.com^
||branch.io^
||appsflyer.com^
||adjust.com^
||kochava.com^
||singular.net^
||braze.com^
||onesignal.com^$third-party
||analytics.twitter.com^
||px.ads.linkedin.com^
||snap.licdn.com^
||tr.snapchat.com^
||ct.pinterest.com^
||mc.yandex.ru^
||top-fwz1.mail.ru^
||hm.baidu.com^
||events.data.microsoft.com^
||vortex.data.microsoft.com^
||telemetry.microsoft.com^
||watson.telemetry.microsoft.com^
||metrics.icloud.com^
||telemetry.mozilla.org^
||incoming.telemetry.mozilla.org^
||discord.com/api/*/science$xhr
||discordapp.com/api/*/science$xhr
||sentry.io^$third-party
||bugsnag.com^$third-party

! === Crypto Miners & Malicious Trackers ===
||coinhive.com^
||coin-hive.com^
||authedmine.com^
||cryptoloot.pro^
||jsecoin.com^
||minero.cc^
||webminepool.com^
||ppoi.org^

! === Generic Ad Path Patterns ===
/ads/banner*$image,script,subdocument
/adserver/*$third-party
/pixel.gif?$third-party,image
/tracking/beacon$third-party

! === Tracking Query Parameter Stripping ($removeparam) ===
$removeparam=fbclid
$removeparam=gclid
$removeparam=msclkid
$removeparam=/^utm_/

! === Cosmetic Element Hiding & Scriptlets ===
##.adsbygoogle
##ins.adsbygoogle
##div[id^="google_ads_iframe"]
##div[id^="div-gpt-ad"]
##iframe[id^="google_ads_iframe"]
##.taboola-container
##.OUTBRAIN
##.ad-banner
##.ad-wrapper
##.sponsored-ad
##[data-ad-slot]
##[data-google-query-id]
youtube.com##ytd-ad-slot-renderer
youtube.com##ytd-in-feed-ad-layout-renderer
youtube.com##.ytp-ad-overlay-container
youtube.com##.ytp-ad-text-overlay
youtube.com#%#//scriptlet('json-prune', 'adPlacements playerAds adSlots auxiliaryUi.messageRenderers.bkaEnforcementMessageViewModel')
youtube.com#%#//scriptlet('json-prune-fetch-response', 'adPlacements playerAds adSlots auxiliaryUi.messageRenderers.bkaEnforcementMessageViewModel', '', '/youtubei/v1/player')
youtube.com#%#//scriptlet('json-prune-xhr-response', 'adPlacements playerAds adSlots', '', '/youtubei/v1/player')
youtube.com#%#//scriptlet('set-constant', 'ytInitialPlayerResponse.adPlacements', 'undefined')
youtube.com#%#//scriptlet('set-constant', 'ytInitialPlayerResponse.playerAds', 'undefined')
youtube.com#%#//scriptlet('set-constant', 'ytInitialPlayerResponse.adSlots', 'undefined')

! === Essential Compatibility Exceptions ===
@@||accounts.google.com^$document
@@||login.microsoftonline.com^$document
@@||github.com^$document
"#;
