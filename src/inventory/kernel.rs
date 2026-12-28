//! Consultas al kernel en ejecución que una raíz de ficheros no redirige (`uname`, `statvfs`,
//! `getifaddrs`). Van detrás de `Kernel` para que los tests de los detectores fijen sus valores:
//! ningún test de detector llama a `LiveKernel`, que solo se ejerce al ejecutar el binario.

use std::io;
use std::net::Ipv4Addr;

/// Cifras de `statvfs`, en las unidades del kernel. Los detectores calculan los bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsStats {
    /// `f_frsize`: tamaño en bytes de las unidades de `blocks` y `blocks_available`.
    pub fragment_size: u64,
    /// `f_blocks`.
    pub blocks: u64,
    /// `f_bavail`: bloques libres para un usuario sin privilegios.
    pub blocks_available: u64,
}

/// Una dirección IPv4 de `getifaddrs`, con su máscara si el kernel la da.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Entry {
    pub interface: String,
    pub address: Ipv4Addr,
    pub netmask: Option<Ipv4Addr>,
}

pub trait Kernel {
    /// Máquina del kernel en ejecución (`uname -m`), p. ej. `x86_64` o `aarch64`.
    fn machine(&self) -> io::Result<String>;
    /// `statvfs` del sistema de ficheros montado en `/`.
    fn root_fs(&self) -> io::Result<FsStats>;
    /// Direcciones IPv4 de todas las interfaces.
    fn ipv4_addresses(&self) -> io::Result<Vec<Ipv4Entry>>;
}

/// El kernel en el que se ejecuta DebTune.
#[derive(Debug, Clone, Copy, Default)]
pub struct LiveKernel;

impl Kernel for LiveKernel {
    fn machine(&self) -> io::Result<String> {
        let uts = nix::sys::utsname::uname()?;
        uts.machine()
            .to_str()
            .map(str::to_owned)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "machine is not UTF-8"))
    }

    fn root_fs(&self) -> io::Result<FsStats> {
        let stats = nix::sys::statvfs::statvfs("/")?;
        // `From` y no `as`: en 32 bits estos tipos de libc son más estrechos que u64.
        #[allow(clippy::useless_conversion)]
        Ok(FsStats {
            fragment_size: u64::from(stats.fragment_size()),
            blocks: u64::from(stats.blocks()),
            blocks_available: u64::from(stats.blocks_available()),
        })
    }

    fn ipv4_addresses(&self) -> io::Result<Vec<Ipv4Entry>> {
        let entries = nix::ifaddrs::getifaddrs()?
            .filter_map(|ifa| {
                let address = ifa.address?.as_sockaddr_in()?.ip();
                let netmask = ifa.netmask.and_then(|m| m.as_sockaddr_in().map(|m| m.ip()));
                Some(Ipv4Entry {
                    interface: ifa.interface_name,
                    address,
                    netmask,
                })
            })
            .collect();
        Ok(entries)
    }
}
