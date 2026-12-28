use serde::Deserialize;
use std::fs;
use std::path::PathBuf;

pub const N: usize = 60;

#[allow(non_snake_case)]
#[derive(Debug, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct ProfileConfig {
    pub MAX_BUFFER_ALLOWANCES: u16,
    pub STARTUP_DELAY_COST: u16,
    pub MIN_TRACKED_IDS: usize,
    pub ERROR_FILE_PATH: PathBuf,
    pub LOG_FILE_PATH: PathBuf,
    pub RESOURCE_FILE_PATH: PathBuf,
    pub SYSTEM_FILE_PATH: PathBuf,
    pub HIGH_RAM_USAGE: f64,
    pub HIGH_CPU_USAGE: f64,
    pub DELAY_SECONDS: u64,
    pub SHOULD_PROFILE: bool,
    pub SHOULD_LOG: bool,
    pub SHOULD_LOG_RESOURCES: bool,
    pub MIN_LEAK_RATE: f64,
    pub MIN_R2: f64,
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            MAX_BUFFER_ALLOWANCES: 200,
            STARTUP_DELAY_COST: 30,
            MIN_TRACKED_IDS: 30,
            ERROR_FILE_PATH: PathBuf::from("error.log"),
            LOG_FILE_PATH: PathBuf::from("logfile.log"),
            RESOURCE_FILE_PATH: PathBuf::from("resource.log"),
            SYSTEM_FILE_PATH: PathBuf::from("system.log"),
            HIGH_RAM_USAGE: 80.0,
            HIGH_CPU_USAGE: 80.0,
            DELAY_SECONDS: 30,
            SHOULD_PROFILE: true,
            SHOULD_LOG: true,
            SHOULD_LOG_RESOURCES: true,
            MIN_LEAK_RATE: 16.0,
            MIN_R2: 0.75,
        }
    }
}

pub fn initialize_profile() -> ProfileConfig {
    let contents = match fs::read_to_string("config.toml") {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Warning: could not read config.toml: {e}. Using defaults.");
            return ProfileConfig::default();
        }
    };

    match toml::from_str(&contents) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("Warning: invalid TOML in config.toml: {e}. Using defaults.");
            ProfileConfig::default()
        }
    }
}