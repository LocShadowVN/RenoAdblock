/// Curated offline starter protection list shipped inside RenoAdblock so ad-blocking,
/// tracker blocking, URL parameter stripping, and cosmetic filtering work immediately
/// even before online filter lists (EasyList, EasyPrivacy, AdGuard) are downloaded.
pub const BUILTIN_STARTER_RULES: &str = r#"! Title: RenoAdblock Built-in Starter Shield
! Description: Offline baseline rules for ads, trackers, telemetry, miners, and cosmetic hiding

! === Major Ad Networks ===
||doubleclick.net^
||googlesyndication.com^
||googleadservices.com^
||adservice.google.com^
||pagead2.googlesyndication.com^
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
/pagead/js/adsbygoogle.js
/pixel.gif?$third-party,image
/tracking/beacon$third-party

! === Tracking Query Parameter Stripping ($removeparam) ===
$removeparam=fbclid
$removeparam=gclid
$removeparam=msclkid
$removeparam=/^utm_/

! === Cosmetic Element Hiding ===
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

! === Essential Compatibility Exceptions ===
@@||accounts.google.com^$document
@@||login.microsoftonline.com^$document
@@||github.com^$document
"#;
