use anyhow::ensure;
use anyhow::{Context, Result};
use ip_network::Ipv4Network as Net;
use std::{net::Ipv4Addr, time::Duration};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{
        CreateIpForwardEntry2, DeleteIpForwardEntry2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
    },
    Networking::WinSock::{AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_INET},
};

pub(super) fn sockaddr(ip: Ipv4Addr) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(ip.octets()),
                },
            },
            ..Default::default()
        },
    }
}

/// Windows publishes a new address before duplicate-address detection finishes.
/// Wait until it can actually be selected as the source of outbound packets.
pub(crate) async fn wait_for_address(index: u32, ip: Ipv4Addr) -> Result<()> {
    use windows_sys::Win32::{
        Foundation::ERROR_NOT_FOUND,
        NetworkManagement::IpHelper::{GetUnicastIpAddressEntry, MIB_UNICASTIPADDRESS_ROW},
        Networking::WinSock::{IpDadStatePreferred, IpDadStateTentative},
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let mut row = MIB_UNICASTIPADDRESS_ROW {
                InterfaceIndex: index,
                Address: sockaddr(ip),
                ..Default::default()
            };
            let status = unsafe { GetUnicastIpAddressEntry(&mut row) };
            if status == 0 {
                if row.DadState == IpDadStatePreferred {
                    return Ok(());
                }
                ensure!(
                    row.DadState == IpDadStateTentative,
                    "Windows rejected TUN address {ip} (DAD state {})",
                    row.DadState
                );
            } else if status != ERROR_NOT_FOUND {
                return Err(std::io::Error::from_raw_os_error(status as i32))
                    .context("Read Wintun IPv4 address");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .context("Windows TUN address did not become ready")?
}

pub(super) fn route(index: u32, gateway: Ipv4Addr, net: Net, add: bool) -> Result<()> {
    let mut row = MIB_IPFORWARD_ROW2::default();
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceIndex = index;
    row.DestinationPrefix.Prefix = sockaddr(net.network_address());
    row.DestinationPrefix.PrefixLength = net.netmask();
    // A peer next hop avoids the broadcast /32 routes Windows synthesizes
    // for on-link prefixes. Those collide with DNS host routes.
    row.NextHop = sockaddr(gateway);
    row.Metric = 0;
    let status = unsafe {
        if add {
            CreateIpForwardEntry2(&row)
        } else {
            DeleteIpForwardEntry2(&row)
        }
    };
    if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status as i32)).with_context(|| {
            format!(
                "{} Windows TUN route {net} on interface {index}",
                if add { "Create" } else { "Delete" }
            )
        });
    }
    Ok(())
}
