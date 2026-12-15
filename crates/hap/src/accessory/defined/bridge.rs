use serde::ser::{Serialize, SerializeStruct, Serializer};

use futures::executor;

use crate::{
    accessory::{AccessoryInformation, HapAccessory},
    characteristic::HapCharacteristic,
    service::{
        accessory_information::AccessoryInformationService,
        protocol_information::ProtocolInformationService, HapService,
    },
    HapType,
    Result,
};

/// Bridge Accessory.
#[derive(Debug, Default)]
pub struct BridgeAccessory {
    /// ID of the Bridge Accessory.
    id: u64,

    /// Accessory Information Service.
    pub accessory_information: AccessoryInformationService,

    /// HAP Protocol Information Service (required on a bridge's primary accessory).
    pub protocol_information: ProtocolInformationService,
}

impl BridgeAccessory {
    /// Creates a new Bridge Accessory.
    pub fn new(id: u64, information: AccessoryInformation) -> Result<Self> {
        let accessory_information = information.to_service(1, id)?;
        // AccessoryInformation occupies iids 1..=7; place this service after it.
        let mut protocol_information = ProtocolInformationService::new(8, id);
        executor::block_on(
            protocol_information
                .version
                .set_value(serde_json::Value::String("1.1.0".to_owned())),
        )?;

        Ok(Self {
            id,
            accessory_information,
            protocol_information,
        })
    }
}

impl HapAccessory for BridgeAccessory {
    fn get_id(&self) -> u64 { self.id }

    fn set_id(&mut self, id: u64) { self.id = id; }

    fn get_service(&self, hap_type: HapType) -> Option<&dyn HapService> {
        for service in self.get_services() {
            if service.get_type() == hap_type {
                return Some(service);
            }
        }
        None
    }

    fn get_mut_service(&mut self, hap_type: HapType) -> Option<&mut dyn HapService> {
        for service in self.get_mut_services() {
            if service.get_type() == hap_type {
                return Some(service);
            }
        }
        None
    }

    fn get_services(&self) -> Vec<&dyn HapService> { vec![&self.accessory_information, &self.protocol_information] }

    fn get_mut_services(&mut self) -> Vec<&mut dyn HapService> { vec![&mut self.accessory_information, &mut self.protocol_information] }
}

impl Serialize for BridgeAccessory {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("HapAccessory", 2)?;
        state.serialize_field("aid", &self.get_id())?;
        state.serialize_field("services", &self.get_services())?;
        state.end()
    }
}
