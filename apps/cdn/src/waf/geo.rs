use anyhow::{Result, ensure};
use maxminddb::{Reader, geoip2};
use std::{net::IpAddr, path::PathBuf};

#[derive(Default)]
pub struct Databases {
    location: Option<Reader<Vec<u8>>>,
    asn: Option<Reader<Vec<u8>>>,
}

#[derive(Default)]
pub(super) struct Location {
    pub country: Option<String>,
    pub regions: Vec<String>,
    pub asn: Option<u32>,
}

impl Databases {
    pub fn load(location: Option<PathBuf>, asn: Option<PathBuf>) -> Result<Self> {
        let db = Self {
            location: location.map(Reader::open_readfile).transpose()?,
            asn: asn.map(Reader::open_readfile).transpose()?,
        };
        if let Some(reader) = &db.location {
            let name = &reader.metadata.database_type;
            ensure!(
                name.ends_with("-City") || name.ends_with("-Country"),
                "expected a Country or City MMDB"
            );
        }
        if let Some(reader) = &db.asn {
            ensure!(
                reader.metadata.database_type.ends_with("-ASN"),
                "expected an ASN MMDB"
            );
        }
        Ok(db)
    }

    pub(super) fn check(&self, matcher: &super::Matcher) -> Result<()> {
        use super::Matcher::*;
        match matcher {
            Country(_) => ensure!(self.location.is_some(), "WAF country requires --geo-mmdb"),
            Region(_) => ensure!(
                self.location
                    .as_ref()
                    .is_some_and(|r| r.metadata.database_type.ends_with("-City")),
                "WAF region requires a City --geo-mmdb"
            ),
            Asn(_) => ensure!(self.asn.is_some(), "WAF ASN requires --asn-mmdb"),
            _ => {}
        }
        Ok(())
    }

    pub(super) fn lookup(&self, client: Option<IpAddr>) -> Location {
        let mut loc = Location::default();
        let Some(ip) = client else { return loc };
        if let Some(reader) = &self.location
            && let Ok(result) = reader.lookup(ip)
            && let Ok(Some(city)) = result.decode::<geoip2::City>()
            && let Some(country) = city.country.iso_code
        {
            loc.country = Some(country.into());
            for code in city.subdivisions.iter().filter_map(|s| s.iso_code) {
                loc.regions.push(format!("{country}-{code}"));
            }
        }
        if let Some(reader) = &self.asn
            && let Ok(result) = reader.lookup(ip)
            && let Ok(Some(record)) = result.decode::<geoip2::Asn>()
        {
            loc.asn = record.autonomous_system_number;
        }
        loc
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::waf::Matcher;

    #[test]
    #[ignore = "requires public MaxMind test-data files in EDGE_TEST_MMDB"]
    fn lookup_public_mmdb_fixtures() {
        let root = PathBuf::from(std::env::var_os("EDGE_TEST_MMDB").unwrap());
        let city = root.join("GeoIP2-City-Test.mmdb");
        let country = root.join("GeoIP2-Country-Test.mmdb");
        let asn = root.join("GeoLite2-ASN-Test.mmdb");
        let db = Databases::load(Some(city.clone()), Some(asn.clone())).unwrap();
        let sample = Some("81.2.69.160".parse().unwrap());
        let loc = db.lookup(sample);
        assert_eq!(loc.country.as_deref(), Some("GB"));
        assert!(loc.regions.contains(&"GB-ENG".to_string()));
        assert_eq!(
            db.lookup(Some("1.128.0.123".parse().unwrap())).asn,
            Some(1221)
        );
        let countries = Databases::load(Some(country), None).unwrap();
        assert_eq!(countries.lookup(sample).country.as_deref(), Some("GB"));
        assert!(countries.check(&Matcher::Region("GB-ENG".into())).is_err());
        assert!(Databases::load(Some(asn), None).is_err());
        assert!(Databases::load(None, Some(city)).is_err());
    }
}
