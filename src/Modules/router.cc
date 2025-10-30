#include <omnetpp.h>
#include "helpers.h"
#include <map>
#include <sstream>
#include <string>     // <--- ADD THIS
#include <vector>
#include <algorithm>
#include <iomanip>
#include <iostream>

using namespace omnetpp;
using namespace std;

// (Struct Route remains the same)
struct Route {
    long dest;
    int metric;
    int gateIndex; // -1 for LAN
    long nextHopModId;
};

class Router : public cSimpleModule {
  private:
    map<long, Route> routingTable;
    double ripInterval;
    cMessage *ripTimer = nullptr;

    void printRoutingTable() {
        EV_INFO << "--- Routing Table (Router ID=" << getId() << ", Time=" << simTime() << ") ---\n";
        if (routingTable.empty()) {
            EV_INFO << "  (Table is empty)\n";
        } else {
            EV_INFO << "  " << std::left << std::setw(16) << "Destination" // Widened to 16
                     << "| " << std::right << std::setw(6) << "Metric"
                     << " | " << std::left << std::setw(8) << "Out Gate"
                     << " | " << "Next Hop ID\n";
            EV_INFO << "  ----------------|--------|----------|------------\n"; // Adjusted separator
            for (const auto& [destAddr, routeInfo] : routingTable) {
                 string outGateStr = (routeInfo.gateIndex == -1) ? "LAN" : "WAN[" + to_string(routeInfo.gateIndex) + "]";
                 string destIPStr = "192.168.1." + to_string(destAddr); // Create full IP string
                 EV_INFO << "  " << std::left << std::setw(16) << destIPStr // Print full IP
                          << "| " << std::right << std::setw(6) << routeInfo.metric
                          << " | " << std::left << std::setw(8) << outGateStr
                          << " | " << routeInfo.nextHopModId << "\n";
            }
        }
        EV_INFO << "------------------------------------------------------\n"; // Adjusted
    }


  protected:
    virtual void initialize() override {
        ripInterval = par("ripInterval").doubleValue();
        EV_INFO << "[Router id=" << getId() << "] Initializing. RIP Interval=" << ripInterval << "s.\n";

        const char* s = par("localServers").stringValue();
        stringstream ss(s ? s : "");
        string item;
        while (getline(ss, item, ',')) {
            if (item.empty()) continue;
            try {
                 long destAddr = stol(item);
                 if (destAddr > 0) {
                     routingTable[destAddr] = {destAddr, 1, -1, -1};
                     EV_INFO << "[Router id=" << getId() << "] Adding initial local route: Dest=192.168.1." << destAddr << ", Metric=1, Via=LAN\n";
                 }
            } catch (const std::exception& e) {
                 EV_ERROR << "[Router id=" << getId() << "] Error parsing localServers '" << item << "': " << e.what() << "\n";
            }
        }
        printRoutingTable();

        ripTimer = new cMessage("RIP_UPDATE_TIMER");
        scheduleAt(simTime() + uniform(0.1, 1.0) * ripInterval, ripTimer);
        EV_DETAIL << "[Router id=" << getId() << "] First RIP update scheduled.\n";
    }

    virtual void handleMessage(cMessage *msg) override {
        if (msg == ripTimer) {
            EV_INFO << "[Router id=" << getId() << "] RIP Timer expired. Sending updates.\n";
            sendRipUpdate();
            scheduleAt(simTime() + ripInterval, ripTimer);
            return;
        }

        if (msg->getKind() == RIP_UPDATE) {
            EV_INFO << "[Router id=" << getId() << "] <<< Received RIP_UPDATE from NeighborID=" << SRC(msg) << " on gate '" << msg->getArrivalGate()->getFullName() << "'\n";
            processRipUpdate(msg);
            delete msg;
            return;
        }

        cGate* arrivalGate = msg->getArrivalGate();
        long dst = DST(msg);
        EV_DETAIL << "[Router id=" << getId() << "] Handling data packet '" << msg->getName() << "' for Dest=192.168.1." << dst << " arrived on '" << arrivalGate->getFullName() << "'\n";

        auto it = routingTable.find(dst);
        if (it != routingTable.end()) {
            Route& routeInfo = it->second;
            if (routeInfo.gateIndex == -1) {
                if (arrivalGate != gate("lan$i")) {
                    EV_INFO << "[Router id=" << getId() << "] >>> Forwarding '" << msg->getName() << "' to Dest=192.168.1." << dst << " via LOCAL LAN\n";
                    send(msg, "lan$o");
                } else {
                    EV_INFO << "[Router id=" << getId() << "] --- Dropping '" << msg->getName() << "' (already on destination LAN)\n";
                    delete msg;
                }
            } else {
                EV_INFO << "[Router id=" << getId() << "] >>> Forwarding '" << msg->getName() << "' to Dest=192.168.1." << dst << " via WAN[" << routeInfo.gateIndex << "]\n";
                send(msg, "wan$o", routeInfo.gateIndex);
            }
            return;
        }

        EV_WARN << "[Router id=" << getId() << "] No route found for Dest=192.168.1." << dst << ". Flooding packet '" << msg->getName() << "'.\n";
                                                                                                                              // ^ ADDED

        if (arrivalGate != gate("lan$i")) {
            EV_DETAIL << "[Router id=" << getId() << "] Flooding '" << msg->getName() << "' to LAN.\n";
            send(msg->dup(), "lan$o");
        }

        int numWanGates = gateSize("wan");
        int arrivalWanIndex = -1;
         if (arrivalGate->getBaseName() == string("wan") && arrivalGate->isVector()) {
             arrivalWanIndex = arrivalGate->getIndex();
         }

        for (int i = 0; i < numWanGates; i++) {
            if (i != arrivalWanIndex) {
                EV_DETAIL << "[Router id=" << getId() << "] Flooding '" << msg->getName() << "' to WAN[" << i << "].\n";
                send(msg->dup(), "wan$o", i);
            }
        }
        delete msg;
    }

    virtual void sendRipUpdate() {
        int numWanGates = gateSize("wan");
        EV_DETAIL << "[Router id=" << getId() << "] Preparing RIP updates for " << numWanGates << " WAN gates.\n";

        for (int gateIdx = 0; gateIdx < numWanGates; gateIdx++) {
            auto *updateMsg = mk("RIP_UPDATE", RIP_UPDATE, getId(), 0);
            int routesIncluded = 0;

            for (auto const& [destAddr, routeInfo] : routingTable) {
                if (routeInfo.gateIndex == gateIdx) {
                    EV_DETAIL << "[Router id=" << getId() << "] Split Horizon: Skipping route to 192.168.1." << destAddr << " for update out WAN[" << gateIdx << "]\n";
                    continue;
                }
                updateMsg->addPar(("dest_" + to_string(routesIncluded)).c_str()).setLongValue(routeInfo.dest);
                updateMsg->addPar(("metric_" + to_string(routesIncluded)).c_str()).setLongValue(routeInfo.metric);
                routesIncluded++;
            }
            updateMsg->addPar("routeCount").setLongValue(routesIncluded);

            if (routesIncluded > 0) {
                 EV_INFO << "[Router id=" << getId() << "] >>> Sending RIP_UPDATE with " << routesIncluded << " routes out WAN[" << gateIdx << "]\n";
                 send(updateMsg->dup(), "wan$o", gateIdx);
            } else {
                 EV_DETAIL << "[Router id=" << getId() << "] No routes to send out WAN[" << gateIdx << "]\n";
            }
            delete updateMsg;
        }
    }

    virtual void processRipUpdate(cMessage *msg) {
        long neighborModId = SRC(msg);
        cGate *inGate = msg->getArrivalGate();
         if (!inGate || !inGate->isVector() || string(inGate->getName()) != "wan") {
              EV_WARN << "[Router id=" << getId() << "] Ignoring RIP update from non-WAN gate.\n";
              return;
         }
        int arrivalGateIndex = inGate->getIndex();
        int routeCount = msg->par("routeCount").longValue();
        bool tableChanged = false;

        EV_INFO << "[Router id=" << getId() << "] Processing RIP update from NeighborID=" << neighborModId << " on WAN[" << arrivalGateIndex << "] (" << routeCount << " routes).\n";

        for (int i = 0; i < routeCount; i++) {
            long destAddr = msg->par(("dest_" + to_string(i)).c_str()).longValue();
            int neighborMetric = msg->par(("metric_" + to_string(i)).c_str()).longValue();
            int newMetric = neighborMetric + 1;
            if (newMetric > 15) newMetric = 16;

            auto it = routingTable.find(destAddr);

            if (it == routingTable.end()) {
                if (newMetric < 16) {
                    routingTable[destAddr] = {destAddr, newMetric, arrivalGateIndex, neighborModId};
                    tableChanged = true;
                    EV_INFO << "[Router id=" << getId() << "] +++ NEW Route Added: Dest=192.168.1." << destAddr << ", Metric=" << newMetric << ", Via=WAN[" << arrivalGateIndex << "] (Neighbor=" << neighborModId << ")\n";
                }
            } else {
                Route& existingRoute = it->second;
                if (existingRoute.nextHopModId == neighborModId) {
                    if (newMetric != existingRoute.metric) {
                        if (newMetric >= 16) {
                             EV_INFO << "[Router id=" << getId() << "] --- Route REMOVED (Poisoned): Dest=192.168.1." << destAddr << " via Neighbor=" << neighborModId << "\n";
                             routingTable.erase(it);
                             tableChanged = true;
                        } else {
                             existingRoute.metric = newMetric;
                             tableChanged = true;
                             EV_INFO << "[Router id=" << getId() << "] *** Route UPDATED (Metric Change): Dest=192.168.1." << destAddr << ", NewMetric=" << newMetric << ", Via=WAN[" << arrivalGateIndex << "] (Neighbor=" << neighborModId << ")\n";
                        }
                    }
                } else {
                    if (newMetric < existingRoute.metric) {
                        EV_INFO << "[Router id=" << getId() << "] +++ BETTER Route Found: Dest=192.168.1." << destAddr << ", NewMetric=" << newMetric << ", Via=WAN[" << arrivalGateIndex << "] (Neighbor=" << neighborModId << ") (OldMetric=" << existingRoute.metric << ", OldNeighbor=" << existingRoute.nextHopModId << ")\n";
                        existingRoute = {destAddr, newMetric, arrivalGateIndex, neighborModId};
                        tableChanged = true;
                    } else {
                         EV_DETAIL << "[Router id=" << getId() << "] Received worse/equal route for Dest=192.168.1." << destAddr << " from Neighbor=" << neighborModId << " (NewMetric=" << newMetric << ", ExistingMetric=" << existingRoute.metric << "). Ignoring.\n";
                    }
                }
            }
        }

        if (tableChanged) {
            EV_INFO << "[Router id=" << getId() << "] Routing table changed.\n";
            printRoutingTable();
            EV_INFO << "[Router id=" << getId() << "] >>> Sending TRIGGERED RIP update.\n";
            sendRipUpdate();
        } else {
             EV_DETAIL << "[Router id=" << getId() << "] RIP update processed, no changes to routing table.\n";
        }
    }

    virtual void finish() override {
        EV_INFO << "[Router id=" << getId() << "] Simulation finishing.\n";
        printRoutingTable();
        if (ripTimer) {
             cancelAndDelete(ripTimer);
             ripTimer = nullptr;
        }
    }
};

Define_Module(Router);
