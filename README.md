# Bus Smart Transfer System v1.0

> C Language | Visual Studio 2022/2025/2026 (MSVC) Compatible
> Single-file project, zero external dependencies

---

## Build & Run

### Method 1: Visual Studio IDE (Recommended)

1. Open **Visual Studio 2026**
2. Create a new **Console App** project, select **C** language
3. Replace `main.c` content with `bus_system.c`
4. Press **F5** to build and run

Or via **Developer Command Prompt**:
```cmd
cl /W3 /std:c11 bus_system.c /Fe:bus_system.exe
bus_system.exe
```

### Method 2: MinGW-w64 / GCC

```bash
gcc -o bus_system bus_system.c -Wall -std=c11 -O2
./bus_system.exe
```

### Method 3: Online Compiler
Upload `bus_system.c` to [godbolt.org](https://godbolt.org) and run.

---

## Default Admin Account

| Username | Password |
|----------|----------|
| admin    | admin123 |

---

## Feature List

### Account System
| Feature | Description |
|---------|-------------|
| Register | Support Admin/Passenger roles |
| Login    | Username + password verification |
| Password Encryption | XOR + Hex encoding, plaintext never stored on disk |

### Admin Panel - Graph Structure CRUD
| Module | Features |
|--------|----------|
| Station Management | Add/Delete/Rename stations (adjacency list graph) |
| Line Management     | Add/Delete/Rename lines, auto-build bidirectional edges |
| Passenger Management| View/Delete/Modify passengers |

### Passenger Panel
| Feature | Details |
|---------|---------|
| Route Query | **BFS min-transfer algorithm**, shows step-by-step route with transfers |
| View Card   | Name, age, card type, balance, status |
| Recharge    | Instant top-up |
| Report Loss | Card becomes unusable; re-invoke to restore |
| Swipe Pay   | Auto-discount by card type (Senior 50%, Student 70%) |

---

## Data Structures

```
Adjacency-List Graph:
StationNode[MAX_STATIONS]
  ├── station_id
  ├── station_name
  └── head -> EdgeNode -> EdgeNode -> NULL
                ├── to_station (target station ID)
                └── line_id    (line ID)

Bus Lines:
BusLine[MAX_LINES]
  ├── line_id
  ├── line_name
  └── stops[MAX_LINE_STOPS] (ordered station ID array)

Passenger Linked List:
g_passenger_head -> Passenger -> Passenger -> NULL
```

## Fare Rules

```
Base fare = stop_count (including start & end) x $2/stop
Actual fare = Base fare x discount_rate
```

Example: Railway Station -> Shopping Mall (5 stops)
- Normal: 5 x 2 = **$10**
- Student: 10 x 0.7 = **$7**
- Senior: 10 x 0.5 = **$5**

---

## BFS Algorithm Design

```
State = (current_station, current_line)
- Same line travel: transfer_count unchanged
- Change line:      transfer_count += 1
- First boarding:    transfer_count = 0

Why adjacency-list over matrix?
- Matrix needs N^N memory for N stations -> explodes at 100+ nodes
- Adjacency-list only stores existing edges -> scales naturally
```

---

## Data Persistence

All data saved to `bus_data.dat` (binary) on exit; auto-restored on next launch.

---

## Demo Data (auto-init on first run)

**12 Stations**: Railway Station, City Center, Gym, University,
Tech Park, Airport, Shopping Mall, Hospital, Park,
Gov Building, North Ring, South Ring

**5 Bus Lines**:
- No.1 Bus: Railway Station → City Center → Gym → University
- No.2 Bus: City Center → Tech Park → Airport → Shopping Mall
- No.3 Bus: Railway Station → Hospital → Park → Gov Building
- Metro Line 1: University → Tech Park → Gov Building → North Ring → South Ring
- Metro Line 2: Railway Station → City Center → Tech Park → Airport → North Ring → South Ring

**Transfer Examples (BFS test)**:
- Gym → Airport: Take No.1 to City Center, switch to No.2 (1 transfer)
- Hospital → University: Take No.3 to Gov Building, switch Metro L1 (1 transfer)

---

## VS2026 Compatibility Notes

| Fix Item | Original Issue | Solution |
|----------|---------------|----------|
| C4996 warnings | scanf/fopen/strncpy deprecated in MSVC | `_CRT_SECURE_NO_WARNINGS` macro |
| Null-byte bug | XOR encryption could produce `\0` breaking `strlen()` | Switched to hex encoding (`%02X`) |
| Double-free | BFS freed `cur` inside edge-loop AND outside loop | Unified free point after loop |
| EOF hang | `pause_enter()` infinite loop if stdin closed | Check `c != EOF` in condition |
| Variable declarations | C89 strict mode requires vars at block start | All variables declared at function/block top |
| Buffer safety | `strncpy` no guaranteed null-termination | Manual null terminator appended |
