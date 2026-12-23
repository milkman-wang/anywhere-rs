use std::ops::RangeInclusive;

use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HysteriaCongestionControl {
    #[default]
    Brutal,
    Bbr,
}

impl HysteriaCongestionControl {
    pub const UPLOAD_MBPS_RANGE: RangeInclusive<i32> = 0..=1000;
    pub const UPLOAD_MBPS_DEFAULT: i32 = 20;
    pub const DOWNLOAD_MBPS_RANGE: RangeInclusive<i32> = 0..=1000;
    pub const DOWNLOAD_MBPS_DEFAULT: i32 = 50;

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Brutal => "Brutal",
            Self::Bbr => "BBR",
        }
    }

    pub fn clamp_upload_mbps(raw: i32) -> i32 {
        raw.clamp(
            *Self::UPLOAD_MBPS_RANGE.start(),
            *Self::UPLOAD_MBPS_RANGE.end(),
        )
    }

    pub fn clamp_download_mbps(raw: i32) -> i32 {
        raw.clamp(
            *Self::DOWNLOAD_MBPS_RANGE.start(),
            *Self::DOWNLOAD_MBPS_RANGE.end(),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HysteriaObfuscation {
    Salamander {
        password: String,
    },
    Gecko {
        password: String,
        min_packet_size: i32,
        max_packet_size: i32,
    },
}

impl HysteriaObfuscation {
    pub const GECKO_MIN_PACKET_SIZE_DEFAULT: i32 = 512;
    pub const GECKO_MAX_PACKET_SIZE_DEFAULT: i32 = 1200;
    pub const GECKO_PACKET_SIZE_RANGE: RangeInclusive<i32> = 0..=2048;

    pub fn password(&self) -> &str {
        match self {
            Self::Salamander { password } | Self::Gecko { password, .. } => password,
        }
    }

    pub const fn type_tag(&self) -> &'static str {
        match self {
            Self::Salamander { .. } => "salamander",
            Self::Gecko { .. } => "gecko",
        }
    }

    pub fn normalized_gecko_sizes(raw_min: Option<i32>, raw_max: Option<i32>) -> (i32, i32) {
        let normalize = |raw: Option<i32>, default: i32| {
            raw.filter(|value| *value > 0).unwrap_or(default).clamp(
                *Self::GECKO_PACKET_SIZE_RANGE.start(),
                *Self::GECKO_PACKET_SIZE_RANGE.end(),
            )
        };
        let low = normalize(raw_min, Self::GECKO_MIN_PACKET_SIZE_DEFAULT);
        let high = normalize(raw_max, Self::GECKO_MAX_PACKET_SIZE_DEFAULT);
        (low, high.max(low))
    }

    pub fn make(
        raw_type: Option<&str>,
        password: Option<&str>,
        gecko_min_packet_size: Option<i32>,
        gecko_max_packet_size: Option<i32>,
    ) -> Option<Self> {
        let password = password.unwrap_or_default().to_owned();
        match raw_type?.to_lowercase().as_str() {
            "salamander" => Some(Self::Salamander { password }),
            "gecko" => {
                let (min_packet_size, max_packet_size) =
                    Self::normalized_gecko_sizes(gecko_min_packet_size, gecko_max_packet_size);
                Some(Self::Gecko {
                    password,
                    min_packet_size,
                    max_packet_size,
                })
            }
            _ => None,
        }
    }
}

impl Serialize for HysteriaObfuscation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("type", self.type_tag())?;
        map.serialize_entry("password", self.password())?;
        if let Self::Gecko {
            min_packet_size,
            max_packet_size,
            ..
        } = self
        {
            map.serialize_entry("minPacketSize", min_packet_size)?;
            map.serialize_entry("maxPacketSize", max_packet_size)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for HysteriaObfuscation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Stored {
            #[serde(default, rename = "type")]
            kind: Option<String>,
            #[serde(default)]
            password: Option<String>,
            #[serde(default)]
            min_packet_size: Option<i32>,
            #[serde(default)]
            max_packet_size: Option<i32>,
        }

        let stored = Stored::deserialize(deserializer)?;
        Self::make(
            stored.kind.as_deref(),
            stored.password.as_deref(),
            stored.min_packet_size,
            stored.max_packet_size,
        )
        .ok_or_else(|| {
            serde::de::Error::custom(format!(
                "unsupported Hysteria obfuscation type: {}",
                stored.kind.as_deref().unwrap_or("null")
            ))
        })
    }
}

fn upload_mbps_default() -> i32 {
    HysteriaCongestionControl::UPLOAD_MBPS_DEFAULT
}

fn download_mbps_default() -> i32 {
    HysteriaCongestionControl::DOWNLOAD_MBPS_DEFAULT
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", try_from = "StoredHysteriaConfiguration")]
pub struct HysteriaConfiguration {
    pub password: String,
    pub congestion_control: HysteriaCongestionControl,
    pub upload_mbps: i32,
    pub download_mbps: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub obfuscation: Option<HysteriaObfuscation>,
    pub server_name: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub insecure_skip_verify: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredHysteriaConfiguration {
    password: String,
    #[serde(default)]
    congestion_control: HysteriaCongestionControl,
    #[serde(default = "upload_mbps_default")]
    upload_mbps: i32,
    #[serde(default = "download_mbps_default")]
    download_mbps: i32,
    #[serde(default)]
    obfuscation: Option<HysteriaObfuscation>,
    server_name: String,
    #[serde(default)]
    insecure_skip_verify: bool,
}

impl TryFrom<StoredHysteriaConfiguration> for HysteriaConfiguration {
    type Error = String;

    fn try_from(stored: StoredHysteriaConfiguration) -> Result<Self, String> {
        if !HysteriaCongestionControl::UPLOAD_MBPS_RANGE.contains(&stored.upload_mbps) {
            return Err("uploadMbps must be in 0..1000".into());
        }
        if !HysteriaCongestionControl::DOWNLOAD_MBPS_RANGE.contains(&stored.download_mbps) {
            return Err("downloadMbps must be in 0..1000".into());
        }
        Ok(Self {
            password: stored.password,
            congestion_control: stored.congestion_control,
            upload_mbps: stored.upload_mbps,
            download_mbps: stored.download_mbps,
            obfuscation: stored.obfuscation,
            server_name: stored.server_name,
            insecure_skip_verify: stored.insecure_skip_verify,
        })
    }
}

impl HysteriaConfiguration {
    pub fn clamped(
        password: impl Into<String>,
        congestion_control: HysteriaCongestionControl,
        upload_mbps: i32,
        download_mbps: i32,
        obfuscation: Option<HysteriaObfuscation>,
        server_name: impl Into<String>,
    ) -> Self {
        Self {
            password: password.into(),
            congestion_control,
            upload_mbps: HysteriaCongestionControl::clamp_upload_mbps(upload_mbps),
            download_mbps: HysteriaCongestionControl::clamp_download_mbps(download_mbps),
            obfuscation,
            server_name: server_name.into(),
            insecure_skip_verify: false,
        }
    }

    pub fn runtime(
        &self,
        proxy_host: impl Into<String>,
        proxy_port: u16,
    ) -> HysteriaRuntimeConfiguration {
        HysteriaRuntimeConfiguration {
            proxy_host: proxy_host.into(),
            proxy_port,
            password: self.password.clone(),
            sni: self.server_name.clone(),
            congestion_control: self.congestion_control,
            upload_mbps: self.upload_mbps,
            download_mbps: self.download_mbps,
            obfuscation: self.obfuscation.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HysteriaRuntimeConfiguration {
    pub proxy_host: String,
    pub proxy_port: u16,
    pub password: String,
    pub sni: String,
    pub congestion_control: HysteriaCongestionControl,
    pub upload_mbps: i32,
    pub download_mbps: i32,
    pub obfuscation: Option<HysteriaObfuscation>,
}

impl HysteriaRuntimeConfiguration {
    pub fn upload_bytes_per_sec(&self) -> u64 {
        u64::from(self.upload_mbps.max(0).unsigned_abs()) * 1_000_000 / 8
    }

    pub fn download_bytes_per_sec(&self) -> u64 {
        u64::from(self.download_mbps.max(0).unsigned_abs()) * 1_000_000 / 8
    }

    pub fn client_rx_bytes_per_sec(&self) -> u64 {
        match self.congestion_control {
            HysteriaCongestionControl::Brutal => self.download_bytes_per_sec(),
            HysteriaCongestionControl::Bbr => 0,
        }
    }
}
