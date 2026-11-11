#include "vault/audit/audit_log.hpp"
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <limits>
#include "esp_timer.h"
#include "nvs.h"

namespace vault::audit {
namespace {
constexpr char kNamespace[] = "vault_audit";
constexpr char kKey[] = "ring_v2";
void put(std::uint8_t* p, std::uint64_t v, std::size_t n) {
    for (std::size_t i = 0; i < n; ++i) { p[i] = v & 255; v >>= 8; }
}
std::uint64_t get(const std::uint8_t* p, std::size_t n) {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < n; ++i) v |= std::uint64_t(p[i]) << (i * 8);
    return v;
}
std::uint32_t crc(const std::uint8_t* p, std::size_t n) {
    std::uint32_t v = 0xffffffff;
    for (std::size_t i = 0; i < n; ++i) {
        // El campo de CRC (16..19) se calcula como cero.
        v ^= i >= 16 && i < 20 ? 0 : p[i];
        for (int b = 0; b < 8; ++b) v = (v >> 1) ^ (0xedb88320U & (0U - (v & 1)));
    }
    return ~v;
}
bool valid_time(const WallTime& t) {
    if (t.year < 2000 || t.year > 2099 || t.month < 1 || t.month > 12 ||
        t.day < 1 || t.hour > 23 || t.minute > 59 || t.second > 59) return false;
    constexpr int days[]{31,28,31,30,31,30,31,31,30,31,30,31};
    return t.day <= days[t.month - 1] + (t.month == 2 && t.year % 4 == 0);
}
// ABI exacto de la revision ESP32 anterior. No se usa para escribir V2.
struct LegacyEntry {
    std::uint64_t monotonic_ms;
    std::uint32_t boot_number;
    std::int32_t result;
    std::uint16_t detail_code;
    std::uint8_t event, reserved;
};
struct LegacyLog {
    std::array<std::uint8_t,4> magic;
    std::uint16_t version, count, next, reserved;
    std::uint32_t boot;
    std::array<LegacyEntry,64> entries;
};
static_assert(sizeof(LegacyEntry) == 24 && sizeof(LegacyLog) == 1552);
}

esp_err_t AuditLog::remember(const esp_err_t r) { last_error_ = r; return r; }
State AuditLog::state() const {
    if (needs_reset_) return State::NeedsReset;
    if (!initialized_) return State::Unavailable;
    return pending_count() || last_error_ != ESP_OK ? State::Pending : State::Ready;
}
std::size_t AuditLog::pending_count() const {
    return std::count(dirty_.begin(), dirty_.end(), true);
}
void AuditLog::encode(std::array<std::uint8_t,kEncodedSize>& out) const {
    out.fill(0);
    std::memcpy(out.data(), "GAU2", 4);
    put(out.data()+4, 2, 2); put(out.data()+6, count_, 2);
    put(out.data()+8, next_, 2); put(out.data()+12, boot_number_, 4);
    for (std::size_t i = 0; i < kCapacity; ++i) {
        const auto& e = entries_[i]; auto* p = out.data()+24+i*32;
        put(p,e.monotonic_ms,8); put(p+8,e.boot_number,4);
        put(p+12,static_cast<std::uint32_t>(e.result),4);
        put(p+16,e.detail_code,2); p[18]=static_cast<std::uint8_t>(e.event);
        p[19]=e.time_valid;
        if (e.time_valid) {
            put(p+20,e.time.year,2); p[22]=e.time.month; p[23]=e.time.day;
            p[24]=e.time.hour; p[25]=e.time.minute; p[26]=e.time.second;
        }
    }
    put(out.data()+16,crc(out.data(),out.size()),4);
}
esp_err_t AuditLog::decode(const std::array<std::uint8_t,kEncodedSize>& in) {
    if (std::memcmp(in.data(),"GAU2",4) || get(in.data()+4,2)!=2)
        return ESP_ERR_INVALID_VERSION;
    if (get(in.data()+16,4)!=crc(in.data(),in.size())) return ESP_ERR_INVALID_CRC;
    const auto count=get(in.data()+6,2), next=get(in.data()+8,2);
    if (count>kCapacity || next>=kCapacity || (count<kCapacity && next!=count) ||
        get(in.data()+10,2)!=0 || get(in.data()+20,4)!=0) return ESP_ERR_INVALID_STATE;
    std::array<Entry,kCapacity> decoded{};
    for (std::size_t i=0;i<count;++i) {
        const auto* p=in.data()+24+i*32; auto& e=decoded[i];
        if (p[18]<1 || p[18]>static_cast<unsigned>(Event::AccountEdited) || p[19]>1 ||
            get(p+27,5)!=0) return ESP_ERR_INVALID_STATE;
        e.monotonic_ms=get(p,8); e.boot_number=static_cast<std::uint32_t>(get(p+8,4));
        const std::uint32_t bits=static_cast<std::uint32_t>(get(p+12,4));
        std::memcpy(&e.result,&bits,sizeof(bits));
        e.detail_code=static_cast<std::uint16_t>(get(p+16,2)); e.event=static_cast<Event>(p[18]);
        e.time_valid=p[19];
        e.time={static_cast<std::uint16_t>(get(p+20,2)),p[22],p[23],p[24],p[25],p[26]};
        if ((e.time_valid && !valid_time(e.time)) ||
            (!e.time_valid && get(p+20,7)!=0)) return ESP_ERR_INVALID_STATE;
    }
    entries_=decoded; count_=static_cast<std::uint16_t>(count);
    next_=static_cast<std::uint16_t>(next); boot_number_=static_cast<std::uint32_t>(get(in.data()+12,4));
    return ESP_OK;
}
esp_err_t AuditLog::load_legacy(const std::uint32_t handle) {
    std::size_t size=0;
    auto result=nvs_get_blob(handle,"ring",nullptr,&size);
    if (result==ESP_ERR_NVS_NOT_FOUND) return ESP_OK;
    if (result!=ESP_OK) return result;
    if (size!=sizeof(LegacyLog)) { needs_reset_=true; return ESP_ERR_INVALID_SIZE; }
    LegacyLog legacy{};
    result=nvs_get_blob(handle,"ring",&legacy,&size);
    if (result!=ESP_OK) return result;
    if (legacy.magic!=std::array<std::uint8_t,4>{'G','A','U','D'} ||
        legacy.version!=1 || legacy.count>64 || legacy.next>=64 ||
        (legacy.count<64 && legacy.next!=legacy.count)) {
        needs_reset_=true; return ESP_ERR_INVALID_VERSION;
    }
    for (std::size_t i=0;i<legacy.count;++i) {
        const auto& e=legacy.entries[i];
        if (e.event<1 || e.event>13) { needs_reset_=true; return ESP_ERR_INVALID_STATE; }
    }
    for (std::size_t i=0;i<legacy.count;++i) {
        const auto& e=legacy.entries[i];
        entries_[i]={e.monotonic_ms,e.boot_number,e.result,e.detail_code,
                     static_cast<Event>(e.event),false,{}};
        dirty_[i]=true;
    }
    count_=legacy.count; next_=legacy.next; boot_number_=legacy.boot; migrated_=true;
    return ESP_OK;
}
esp_err_t AuditLog::initialize() {
    if (initialized_) return remember(ESP_ERR_INVALID_STATE);
    // No reutilizar datos parciales de una lectura anterior fallida.
    entries_={}; dirty_={}; count_=next_=0; boot_number_=0;
    needs_reset_=false; migrated_=false;
    nvs_handle_t handle{};
    auto result=nvs_open(kNamespace,NVS_READONLY,&handle);
    if (result==ESP_ERR_NVS_NOT_FOUND) result=ESP_OK;
    else if (result==ESP_OK) {
        std::size_t size=0;
        result=nvs_get_blob(handle,kKey,nullptr,&size);
        if (result==ESP_ERR_NVS_NOT_FOUND) result=load_legacy(handle);
        else if (result==ESP_OK) {
            if (size!=kEncodedSize) { needs_reset_=true; result=ESP_ERR_INVALID_SIZE; }
            else {
                std::array<std::uint8_t,kEncodedSize> raw{};
                result=nvs_get_blob(handle,kKey,raw.data(),&size);
                if (result==ESP_OK) {
                    result=decode(raw);
                    if (result!=ESP_OK) needs_reset_=true;
                }
            }
        }
        nvs_close(handle);
    }
    if (result!=ESP_OK) return remember(result);
    if (boot_number_==std::numeric_limits<std::uint32_t>::max()) {
        needs_reset_=true; return remember(ESP_ERR_INVALID_STATE);
    }
    ++boot_number_; initialized_=true;
    return append(Event::Boot);
}
esp_err_t AuditLog::append(const Event event,const esp_err_t result,const std::uint16_t detail) {
    if (!initialized_ || needs_reset_) return remember(ESP_ERR_INVALID_STATE);
    if (static_cast<unsigned>(event)<1 || event>Event::AccountEdited) return remember(ESP_ERR_INVALID_ARG);
    if (dirty_[next_] && overwritten_pending_!=std::numeric_limits<std::uint32_t>::max())
        ++overwritten_pending_;
    auto& e=entries_[next_]; e={};
    e.monotonic_ms=static_cast<std::uint64_t>(esp_timer_get_time()/1000);
    e.boot_number=boot_number_; e.event=event; e.result=result; e.detail_code=detail;
    WallTime time{};
    if (clock_ && clock_(time) && valid_time(time)) { e.time=time; e.time_valid=true; }
    dirty_[next_]=true; next_=(next_+1)%kCapacity;
    if (count_<kCapacity) ++count_;
    return flush();
}
esp_err_t AuditLog::flush() {
    if (!initialized_ || needs_reset_) return remember(ESP_ERR_INVALID_STATE);
    std::array<std::uint8_t,kEncodedSize> raw{}; encode(raw);
    nvs_handle_t handle{};
    auto result=nvs_open(kNamespace,NVS_READWRITE,&handle);
    if (result==ESP_OK) {
        result=nvs_set_blob(handle,kKey,raw.data(),raw.size());
        if (result==ESP_OK) result=nvs_commit(handle);
        nvs_close(handle);
    }
    if (result==ESP_OK) dirty_.fill(false);
    return remember(result);
}
esp_err_t AuditLog::archive_invalid(const std::uint32_t handle) {
    std::size_t size=0;
    auto result=nvs_get_blob(handle,kKey,nullptr,&size);
    if (result==ESP_ERR_NVS_NOT_FOUND) return ESP_OK; // ring legado permanece intacto.
    if (result!=ESP_OK) return result;
    if (!size || size>16*1024) return ESP_ERR_INVALID_SIZE;
    auto* bytes=static_cast<std::uint8_t*>(std::malloc(size*2));
    if (!bytes) return ESP_ERR_NO_MEM;
    auto actual=size;
    result=nvs_get_blob(handle,kKey,bytes,&actual);
    if (result==ESP_OK) {
        auto old_size=size;
        const auto prior=nvs_get_blob(handle,"bad_v2",bytes+size,&old_size);
        if (prior==ESP_OK) {
            if (old_size!=size || std::memcmp(bytes,bytes+size,size)) result=ESP_ERR_INVALID_STATE;
        } else if (prior==ESP_ERR_NVS_NOT_FOUND) {
            result=nvs_set_blob(handle,"bad_v2",bytes,size);
            if (result==ESP_OK) result=nvs_commit(handle);
        } else result=prior;
    }
    std::free(bytes); return result;
}
esp_err_t AuditLog::reset_explicit() {
    if (!needs_reset_) return remember(ESP_ERR_INVALID_STATE);
    nvs_handle_t handle{};
    auto result=nvs_open(kNamespace,NVS_READWRITE,&handle);
    if (result==ESP_OK) { result=archive_invalid(handle); nvs_close(handle); }
    if (result!=ESP_OK) return remember(result);
    entries_={}; dirty_={}; count_=next_=0; boot_number_=1;
    needs_reset_=false; initialized_=true; migrated_=false;
    return append(Event::LogReset);
}
esp_err_t AuditLog::read_newest(const std::size_t offset,Entry& out) const {
    if (!initialized_) return ESP_ERR_INVALID_STATE;
    if (offset>=count_) return ESP_ERR_NOT_FOUND;
    out=entries_[(next_+kCapacity-1-offset)%kCapacity]; return ESP_OK;
}
bool AuditLog::entry_pending(const std::size_t offset) const {
    return offset<count_ && dirty_[(next_+kCapacity-1-offset)%kCapacity];
}
const char* event_name(const Event e) {
    switch(e) {
    case Event::Boot:return "ARRANQUE"; case Event::HardwareFailure:return "FALLO HARDWARE";
    case Event::PasswordAccepted:return "MAESTRA ACEPTADA";
    case Event::AuthenticationFailure:return "ACCESO RECHAZADO";
    case Event::SessionOpened:return "SESION ABIERTA"; case Event::SessionLocked:return "SESION CERRADA";
    case Event::AccountWritten:return "CUENTA ESCRITA"; case Event::AccountDeleted:return "CUENTA BORRADA";
    case Event::HidTyped:return "ENVIO HID"; case Event::BackupCreated:return "RESPALDO SD";
    case Event::BackupRestored:return "RESTAURACION SD"; case Event::BiometricReset:return "RESET BIOMETRICO";
    case Event::MirrorRepaired:return "REPLICA REPARADA"; case Event::SecretRevealed:return "CLAVE REVELADA";
    case Event::SensorPrepared:return "PREPARACION FPM"; case Event::VaultMountFailed:return "FALLO MONTAJE";
    case Event::LogReset:return "REINICIO LOGS";
    case Event::AccountEdited:return "CUENTA EDITADA";
    }
    return "EVENTO DESCONOCIDO";
}
} // namespace vault::audit
