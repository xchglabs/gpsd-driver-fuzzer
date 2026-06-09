/*
        let packet_types: [c_uint; 25] = [
            0, // COMMENT_PACKET
            1, // NMEA_PACKET
            2, // AIVDM_PACKET
            3, // GARMINTXT_PACKET
            4, // SIRF_PACKET
            5, // ZODIAC_PACKET
            6, // TSIP_PACKET
            7, // EVERMORE_PACKET   
            8, // ITALK_PACKET
            9, // GARMIN_PACKET
            10, // NAVCOM_PACKET
            11, // UBX_PACKET
            12, // SUPERSTAR2_PACKET
            13, // ONCORE_PACKET
            14, // GEOSTAR_PACKET
            15, // NMEA2000_PACKET
            16, // GREIS_PACKET
            17, // SKY_PACKET
            18, // ALLYSTAR_PACKET
            19, // CASIC_PACKET
            20, // IS_PACKET (Inertial Sense)
            21, // RTCM2_PACKET
            22, // RTCM3_PACKET
            23, // JSON_PACKET
        ];
*/
use std::os::raw::c_uchar;
use std::fmt::Debug;
use rand::random_range;
use zerocopy::IntoBytes;

use crate::gps_data_corpora::{
    AIVDM_SENTENCES, ALLYSTAR_SENTENCES, CASIC_SENTENCES,
    EVERMORE_SENTENCES, GARMINTEXT_SENTENCES, GARMIN_SENTENCES,
    GEOSTAR_SENTENCES, GREIS_SENTENCES, IS_SENTENCES, ITALK_SENTENCES,
    JSON_SENTENCES, NAVCOM_SENTENCES, NMEA2000_SENTENCES, NMEA_SENTENCES,
    ONCORE_SENTENCES, RTCM2_SENTENCES, RTCM3_SENTENCES, SIRF_SENTENCES,
    SKY_SENTENCES, SPARTN_SENTENCES, SUPERSTAR2_SENTENCES, TSIP_SENTENCES,
    UBX_SENTENCES, ZODIAC_SENTENCES
};

const MAX_PACKET_LENGTH: usize = 9216;

#[derive(Debug, Clone, Copy)]
pub enum PacketType {
    Nmea = 1,
    Nmea2000 = 15,
    AIVDM = 2,
    GARMINTXT = 3,
    SIRF = 4,
    ZODIAC = 5,
    TSIP = 6,
    EVERMORE = 7,
    ITALK = 8,
    GARMIN = 9,
    NAVCOM = 10,
    UBX = 11,
    SUPERSTAR2 = 12,
    ONCORE = 13,
    GEOSTAR = 14,
    GREIS = 16,
    SKY = 17,
    ALLYSTAR = 18,
    CASIC = 19,
    IS = 20,
    RTCM2 = 21,
    RTCM3 = 22,
    JSON = 23,
    SPARTN = 24,
}

#[derive(Debug)]
pub struct GpsPacket {
    pub packet_type: PacketType,
    pub packet_data: [c_uchar; MAX_PACKET_LENGTH * 2 + 1],
    pub packet_len: usize,
    pub data_len: usize,
}

impl GpsPacket {
    pub fn new(packet_type: PacketType) -> Self {
        let mut packet = GpsPacket {
            packet_type,
            packet_data: [0; MAX_PACKET_LENGTH * 2 + 1],
            packet_len: 0,
            data_len: 0,
        };
        
        let (data, len) = packet.generate_gps_data();
        packet.packet_data[..data.len()].copy_from_slice(&data);
        packet.packet_len = data.len();
        packet.data_len = len;
        
        packet
    }

    pub fn generate_gps_data(&self) -> (Vec<c_uchar>, usize) {
        match self.packet_type {
            PacketType::Nmea => {
                let index = random_range(0..NMEA_SENTENCES.len());
                let gps_data = NMEA_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::Nmea2000 => {
                let index = random_range(0..NMEA2000_SENTENCES.len());
                let gps_data = NMEA2000_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::AIVDM => {
                let index = random_range(0..AIVDM_SENTENCES.len());
                let gps_data = AIVDM_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::GARMINTXT => {
                let index = random_range(0..GARMINTEXT_SENTENCES.len());
                let gps_data = GARMINTEXT_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::SIRF => {
                let index = random_range(0..SIRF_SENTENCES.len());
                let gps_data = SIRF_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::ZODIAC => {
                let index = random_range(0..ZODIAC_SENTENCES.len());
                let gps_data = ZODIAC_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::TSIP => {
                let index = random_range(0..TSIP_SENTENCES.len());
                let gps_data = TSIP_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::EVERMORE => {
                let index = random_range(0..EVERMORE_SENTENCES.len());
                let gps_data = EVERMORE_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::ITALK => {
                let index = random_range(0..ITALK_SENTENCES.len());
                let gps_data = ITALK_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::GARMIN => {
                let index = random_range(0..GARMIN_SENTENCES.len());
                let gps_data = GARMIN_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::NAVCOM => {
                let index = random_range(0..NAVCOM_SENTENCES.len());
                let gps_data = NAVCOM_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::UBX => {
                let index = random_range(0..UBX_SENTENCES.len());
                let gps_data = UBX_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::SUPERSTAR2 => {
                let index = random_range(0..SUPERSTAR2_SENTENCES.len());
                let gps_data = SUPERSTAR2_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::ONCORE => {
                let index = random_range(0..ONCORE_SENTENCES.len());
                let gps_data = ONCORE_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::GEOSTAR => {
                let index = random_range(0..GEOSTAR_SENTENCES.len());
                let gps_data = GEOSTAR_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::GREIS => {
                let index = random_range(0..GREIS_SENTENCES.len());
                let gps_data = GREIS_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::SKY => {
                let index = random_range(0..SKY_SENTENCES.len());
                let gps_data = SKY_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::ALLYSTAR => {
                let index = random_range(0..ALLYSTAR_SENTENCES.len());
                let gps_data = ALLYSTAR_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::CASIC => {
                let index = random_range(0..CASIC_SENTENCES.len());
                let gps_data = CASIC_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::IS => {
                let index = random_range(0..IS_SENTENCES.len());
                let gps_data = IS_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::RTCM2 => {
                let index = random_range(0..RTCM2_SENTENCES.len());
                let gps_data = RTCM2_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::RTCM3 => {
                let index = random_range(0..RTCM3_SENTENCES.len());
                let gps_data = RTCM3_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::JSON => {
                let index = random_range(0..JSON_SENTENCES.len());
                let gps_data = JSON_SENTENCES[index].as_bytes();
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
            PacketType::SPARTN => {
                let index = random_range(0..SPARTN_SENTENCES.len());
                let gps_data = SPARTN_SENTENCES[index];
                let mut buffer = Vec::with_capacity(MAX_PACKET_LENGTH * 2 + 1);
                buffer.extend_from_slice(gps_data);
                buffer.resize(MAX_PACKET_LENGTH * 2 + 1, 0);
                (buffer, gps_data.len())
            },
        }
    }

    pub fn packet_len(&self) -> usize {
        self.packet_len
    }

    pub fn data_size(&self) -> usize {
        self.data_len
    }

    pub fn packet_data(&self) -> &[u8; MAX_PACKET_LENGTH * 2 + 1] {
        &self.packet_data
    }
}

pub fn random_gps_data() -> GpsPacket {
    let packet_types = [
        PacketType::Nmea, PacketType::Nmea2000, 
        PacketType::AIVDM, PacketType::GARMINTXT, 
        PacketType::SIRF, PacketType::ZODIAC
    ];
    let index = random_range(0..packet_types.len());
    GpsPacket::new(packet_types[index])
}