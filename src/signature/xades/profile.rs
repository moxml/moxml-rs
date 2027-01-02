//! ETSI EN 319 132-1 XAdES baseline profile levels.

use super::XadesError;

/// XAdES baseline profile levels (cumulative: B-LTA ⊃ B-LT ⊃ B-T ⊃ B-B).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Profile {
    /// XAdES-B-B (basic).
    #[default]
    BB,
    /// XAdES-B-T (timestamp).
    BT,
    /// XAdES-B-LT (long-term validation data).
    BLT,
    /// XAdES-B-LTA (archive timestamp).
    BLTA,
}

impl Profile {
    /// Alias matching moxml-ruby's `Profile::B_B`.
    pub const B_B: Profile = Profile::BB;
    /// Alias matching moxml-ruby's `Profile::B_T`.
    pub const B_T: Profile = Profile::BT;
    /// Alias matching moxml-ruby's `Profile::B_LT`.
    pub const B_LT: Profile = Profile::BLT;
    /// Alias matching moxml-ruby's `Profile::B_LTA`.
    pub const B_LTA: Profile = Profile::BLTA;

    /// Normalizes a profile name (symbol-like, string or short alias) to
    /// a [`Profile`].
    ///
    /// Accepts `xades_b_b`, `xades-b-b`, `b-b`, `bb`, `xades-bb`,
    /// `basic`, and the equivalent forms for B-T, B-LT and B-LTA
    /// (case-insensitive, `_` and `-` interchangeable).
    pub fn normalize(value: &str) -> Result<Profile, XadesError> {
        let key = value.trim().to_ascii_lowercase().replace('_', "-");
        match key.as_str() {
            "xades-b-b" | "b-b" | "bb" | "xades-bb" | "basic" => Ok(Profile::BB),
            "xades-b-t" | "b-t" | "bt" | "xades-bt" => Ok(Profile::BT),
            "xades-b-lt" | "b-lt" | "blt" | "xades-blt" => Ok(Profile::BLT),
            "xades-b-lta" | "b-lta" | "blta" | "xades-blta" => Ok(Profile::BLTA),
            _ => Err(XadesError::UnknownProfile(value.to_string())),
        }
    }

    /// Human-readable baseline label (e.g. `"XAdES-B-LT"`).
    pub fn label(self) -> &'static str {
        match self {
            Profile::BB => "XAdES-B-B",
            Profile::BT => "XAdES-B-T",
            Profile::BLT => "XAdES-B-LT",
            Profile::BLTA => "XAdES-B-LTA",
        }
    }

    /// Numeric profile level (`B-B` = 0 … `B-LTA` = 3).
    pub fn level(self) -> u8 {
        match self {
            Profile::BB => 0,
            Profile::BT => 1,
            Profile::BLT => 2,
            Profile::BLTA => 3,
        }
    }

    /// True when `self` is at least the `required` level.
    pub fn at_least(self, required: Profile) -> bool {
        self.level() >= required.level()
    }

    /// Highest profile whose required features are satisfied, matching
    /// moxml-ruby's `Profile.detect`.
    pub fn detect(satisfied: &ProfileSatisfaction) -> Option<Profile> {
        if satisfied.b_lta {
            Some(Profile::BLTA)
        } else if satisfied.b_lt {
            Some(Profile::BLT)
        } else if satisfied.b_t {
            Some(Profile::BT)
        } else if satisfied.b_b {
            Some(Profile::BB)
        } else {
            None
        }
    }
}

impl std::fmt::Display for Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

/// Per-level feature satisfaction used by [`Profile::detect`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProfileSatisfaction {
    pub b_b: bool,
    pub b_t: bool,
    pub b_lt: bool,
    pub b_lta: bool,
}
