package simple_dns_http;

channel P2P extends ned.DatarateChannel
{
    datarate = 100Mbps;
    delay = 0.2ms;
}

// --- MODULE DEFINITIONS ---

simple Router
{
    parameters:
        double ripInterval @unit(s) = default(5s);
        string localServers = default("");
        int numWAN = default(1);
        @display("i=device/router");
    gates:
        inout lan;
        inout wan[numWAN];
}

simple Switch
{
    parameters:
        int numPorts = default(3);
        @display("i=device/switch");
    gates:
        inout ethg[numPorts];
}

simple PC
{
    parameters:
        int dhcpServerAddr;
        int dnsAddr = default(2);
        string dnsQuery = default("kuet.ac.bd");
        double startAt @unit(s) = default(0.5s);
        @display("i=device/laptop");
    gates:
        inout ppp;
}

simple DNS
{
    parameters:
        int address;
        int answerAddr = default(3);
        @display("i=device/server");
    gates:
        inout ppp;
}

simple HTTP
{
    parameters:
        int address;
        double serviceTime @unit(s) = default(5ms);
        int pageSizeBytes = default(20000);
        int mss = default(1000);
        @display("i=device/server");
    gates:
        inout ppp;
}

// MODIFIED simple DHCP definition
simple DHCP
{
    parameters:
        int address;
        int startIP = default(100);
        int endIP = default(254);     // ADDED
        string reservedIPs = default(""); // ADDED
        @display("i=device/server");
    gates:
        inout ppp;
}

simple MaliciousDNS
{
    parameters:
        int address;
        int fakeAnswerAddr;
        int realDnsServerAddr;
    @display("i=device/server");
    gates:
        inout ppp;
}


// --- NETWORK DEFINITION ---

network SimpleNet
{
    parameters:
        // IPs now represent the last octet of 192.168.1.x
        int dnsIP = 253;      // Was 9
        int httpIP = 252;     // Was 10
        int dhcpIP = 254;     // Unchanged
        int evilIP = 251;     // Was 11
        int attackerIP = 250; // Was 12

    submodules:
        // --- LAN 1 (Client LAN) ---
        r1: Router {
            numWAN = 1;
            localServers = ""; // This router knows no servers
            @display("p=300,200");
        }
        s1: Switch {
            numPorts = 3; // 1 router + 2 PCs
            @display("p=300,350");
        }
        pc1: PC {
            dhcpServerAddr = parent.dhcpIP;
            dnsAddr = parent.dnsIP;
            startAt = 1s;
            @display("p=200,500");
        }
        pc2: PC {
            dhcpServerAddr = parent.dhcpIP;
            dnsAddr = parent.dnsIP;
            startAt = 1.1s; // Stagger start time slightly
            @display("p=400,500");
        }

        // --- LAN 2 (Server LAN) ---
        r2: Router {
            numWAN = 1;
            // MODIFIED: Router now knows the new static IPs
            localServers = "250,251,252,253,254";
            @display("p=600,200");
        }
        s2: Switch {
            numPorts = 6; // 1 for Router, 5 for servers
            @display("p=600,350");
        }
        dns: DNS {
            address = parent.dnsIP;
            answerAddr = parent.httpIP;
            @display("p=500,500");
        }
        http: HTTP {
            address = parent.httpIP;
            @display("p=600,500");
        }
        // MODIFIED: DHCP parameters updated for the new pool
        dhcp: DHCP {
            address = parent.dhcpIP;
            startIP = 1;       // Pool starts at 192.168.1.1
            endIP = 254;       // Pool ends at 192.168.1.254
            // Tell the server which IPs to NEVER lease
            reservedIPs = "250,251,252,253,254";
            @display("p=700,500");
        }
        evil: HTTP {
            address = parent.evilIP;
            pageSizeBytes = 1000; // Fake page is smaller
            @display("p=800,500");
        }
        malicious: MaliciousDNS {
            address = parent.attackerIP;
            fakeAnswerAddr = parent.evilIP;
            realDnsServerAddr = parent.dnsIP;
            @display("p=900,500");
        }

    connections:
        // Connect the two routers via WAN
        r1.wan[0] <--> P2P <--> r2.wan[0];

        // Connect LAN 1
        r1.lan <--> P2P <--> s1.ethg[0];
        pc1.ppp <--> P2P <--> s1.ethg[1];
        pc2.ppp <--> P2P <--> s1.ethg[2];

        // Connect LAN 2
        r2.lan <--> P2P <--> s2.ethg[0];
        dns.ppp <--> P2P <--> s2.ethg[1];
        http.ppp <--> P2P <--> s2.ethg[2];
        dhcp.ppp <--> P2P <--> s2.ethg[3];
        evil.ppp <--> P2P <--> s2.ethg[4];
        malicious.ppp <--> P2P <--> s2.ethg[5];
}