#include <omnetpp.h>
#include "helpers.h"

using namespace omnetpp;

class MaliciousDNS : public cSimpleModule {
  private:
    int myAddr;
    int fakeHttpIP;
    int realDnsIP;

  protected:
    void initialize() override {
        myAddr = par("address");
        fakeHttpIP = par("fakeAnswerAddr");
        realDnsIP = par("realDnsServerAddr");

        EV_WARN << "[ATTACKER 192.168.1." << myAddr << "] Malicious DNS node started. Will spoof replies for DNS server 192.168.1." << realDnsIP
                << " to point to 192.168.1." << fakeHttpIP << "\n";
    }

    void handleMessage(cMessage *msg) override {
        EV_DETAIL << "[ATTACKER 192.168.1." << myAddr << "] Received message '" << msg->getName() << "' kind=" << msg->getKind() << "\n";
        if (msg->getKind() == DNS_QUERY) {
            long originalDest = DST(msg);
            long victimPC_ID_or_IP = SRC(msg);
            const char* qname = msg->par("qname").stringValue();
            {
                EV_WARN << "[ATTACKER 192.168.1." << myAddr << "] <<< Intercepted DNS_QUERY from 192.168.1." << victimPC_ID_or_IP
                        << " for '" << qname << "' (Original Dest=192.168.1." << originalDest << ").\n";

                EV_WARN << "[ATTACKER 192.168.1." << myAddr << "] >>> Sending FAKE DNS_RESPONSE (Answer=192.168.1." << fakeHttpIP
                        << ", Spoofed Src=192.168.1." << realDnsIP << ") to 192.168.1." << victimPC_ID_or_IP << "\n";

                auto *fakeResp = mk("FAKE_DNS_RESPONSE", DNS_RESPONSE, realDnsIP, victimPC_ID_or_IP);
                fakeResp->addPar("qname").setStringValue(qname);
                fakeResp->addPar("answer").setLongValue(fakeHttpIP);

                sendDelayed(fakeResp, simTime() + 0.0001, "ppp$o");
            }

        } else {
             EV_DETAIL << "[ATTACKER 192.168.1." << myAddr << "] Ignoring non-DNS_QUERY message (kind=" << msg->getKind() << ").\n";
        }

        if (DST(msg) == myAddr) {
             EV_DETAIL << "[ATTACKER 192.168.1." << myAddr << "] Deleting message addressed to self.\n";
             delete msg;
        }
    }
};

Define_Module(MaliciousDNS);
