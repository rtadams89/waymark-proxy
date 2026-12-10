The built-in GeoIP database (geoipv4.csv and geoipv6.csv) is the
"geo-whois-asn-country" dataset of ip-location-db, licensed under CC0:
https://github.com/sapics/ip-location-db

To replace these files with a newer copy, download
geo-whois-asn-country-ipv4.csv and geo-whois-asn-country-ipv6.csv from
https://cdn.jsdelivr.net/npm/@ip-location-db/geo-whois-asn-country/
and rename them to geoipv4.csv and geoipv6.csv.

A running Waymark can download the same files itself (System > Settings,
Update Now or weekly updates); they are saved in conf/geodb/ and used
instead of the built-in copy.
