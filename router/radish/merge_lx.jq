def is_own_tag: ((. // "") | startswith("my-")) or ((. // "") | startswith("storervpn-"));
.[0] as $loc | .[1] as $pub |
($loc.outbounds | map(select(.tag | is_own_tag))) as $own |
($own | map(.tag)) as $owntags |
($pub.outbounds | map(select(.server != null)) | map(select(.tag != null)) | map(select((.tag | is_own_tag) | not))) as $free |
($free | map(.tag)) as $ftags |
($pub.outbounds | map(select(.type == "urltest")) | map(
    .outbounds = ([ (.outbounds // [])[] as $t | select($ftags | index($t)) | $t ])
    | if ((.outbounds | length) == 0) then .outbounds = $ftags else . end
  )) as $ugroups |
($ugroups | map(.tag)) as $ugtags |
($loc.outbounds[] | select(.tag == "proxy")) as $lproxy |
($loc.outbounds[] | select(.tag == "media")) as $lmedia |
($lproxy.outbounds // [] | map(select(is_own_tag))) as $proxy_own |
($lmedia.outbounds // [] | map(select(is_own_tag))) as $media_own |
($pub.outbounds[] | select(.tag == "proxy") | .outbounds // []) as $pubproxy |
($pub.outbounds[] | select(.tag == "media") | .outbounds // []) as $pubmedia |
($pubproxy | map(. as $t | select($ugtags | index($t)))) as $proxy_free |
($pubmedia | map(. as $t | select($ugtags | index($t)))) as $media_free |
($proxy_own + $proxy_free) as $pmem |
($media_own + $media_free) as $mmem |
($lproxy | .outbounds = $pmem
  | .default = (if ($pmem | index($lproxy.default)) != null then $lproxy.default else ($pmem[0] // "auto") end)) as $new_proxy |
($lmedia | .outbounds = $mmem
  | .default = (if ($mmem | index($lmedia.default)) != null then $lmedia.default else ($mmem[0] // "fast") end)) as $new_media |
([ $loc.route.rules[] | select((.inbound // []) | any(. == "xprobe" or . == "naiveprobe" or . == "naiveprobe2")) ]) as $probe_rules |
$loc
| .outbounds = ($own + $free + $ugroups + [$new_proxy, $new_media] + [ $loc.outbounds[] | select(.tag == "direct") ])
| .endpoints = ($loc.endpoints // [])
| .route.rules = ($probe_rules + ($pub.route.rules // []))
