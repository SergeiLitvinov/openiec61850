//! Typed server and model partitions sharing one device memory budget.
use super::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_RESOURCE_LIMIT, OpenIec61850ArenaModelConfig,
    OpenIec61850ArenaServerConfig, OpenIec61850ArenaServerGroupMember, OpenIec61850ArenaServerIo,
    OpenIec61850ArenaServerLayout, c_void, layout, model, output, ptr, ranges_overlap,
    valid_byte_range,
};
use core::alloc::Layout;

/// Configuration for one private server/model pair and its external byte driver.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaDeviceConfig {
    /// Negotiation policy and capacities for one server connection.
    pub server: OpenIec61850ArenaServerConfig,
    /// Private model row, value, named-list and work capacities.
    pub model: OpenIec61850ArenaModelConfig,
    /// Complete mutable extent at io.context (zero for a stateless driver).
    pub context_bytes: usize,
    /// Additional driver-owned buffers outside the context and arena.
    pub external_bytes: usize,
    /// Maximum total retained bytes, including alignment gaps.
    pub maximum_bytes: usize,
}

/// Minimum storage for both partitions and the total device admission charge.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaDeviceLayout {
    /// Minimum backing storage extent and base alignment.
    pub arena: OpenIec61850ArenaServerLayout,
    /// Server occupies the prefix, model starts at model_offset.
    pub server_bytes: usize,
    /// Byte offset of the aligned model partition from the backing address.
    pub model_offset: usize,
    /// Length to pass to model initialization and subsequent model operations.
    pub model_bytes: usize,
    /// Minimum total including caller-declared driver storage.
    pub charged_bytes: usize,
}

/// Non-owning descriptors for the original driver and both caller-owned partitions.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaDeviceBinding {
    /// Initialize the server before admitting this descriptor to a polling group.
    pub member: OpenIec61850ArenaServerGroupMember,
    /// Exclusive region for arena_model_init and model operations.
    pub model: *mut c_void,
    /// Extent of the model partition starting at model.
    pub model_bytes: usize,
}

fn plan(config: OpenIec61850ArenaDeviceConfig) -> Result<OpenIec61850ArenaDeviceLayout, i32> {
    let server = layout(config.server).ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
    let model = model::model_layout(config.model).ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
    let region = |bytes, align| {
        Layout::from_size_align(bytes, align).map_err(|_| OPENIEC61850_STATUS_RESOURCE_LIMIT)
    };
    let (arena, model_offset) = region(server.bytes, server.alignment)?
        .extend(region(model.bytes, model.alignment)?)
        .map_err(|_| OPENIEC61850_STATUS_RESOURCE_LIMIT)?;
    let charged_bytes = charge(config, arena.size())?;
    Ok(OpenIec61850ArenaDeviceLayout {
        arena: OpenIec61850ArenaServerLayout {
            bytes: arena.size(),
            alignment: arena.align(),
        },
        server_bytes: server.bytes,
        model_offset,
        model_bytes: model.bytes,
        charged_bytes,
    })
}

fn charge(config: OpenIec61850ArenaDeviceConfig, bytes: usize) -> Result<usize, i32> {
    bytes
        .checked_add(config.context_bytes)
        .and_then(|n| n.checked_add(config.external_bytes))
        .filter(|&n| n <= config.maximum_bytes)
        .ok_or(OPENIEC61850_STATUS_RESOURCE_LIMIT)
}

/// Calculate requirements with no allocation or I/O. Failure preserves output.
/// # Safety
/// Provide an aligned writable output object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_device_layout(
    config: OpenIec61850ArenaDeviceConfig,
    out: *mut OpenIec61850ArenaDeviceLayout,
) -> i32 {
    crate::abi_support::boundary(|| {
        if !output(ptr::null(), 0, out) {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let required = plan(config)?;
        unsafe { out.write(required) };
        Ok(())
    })
}

/// Partition storage and bind the original driver without initializing either arena or calling I/O.
/// The group member charges the full supplied extent, including surplus storage.
/// # Safety
/// Supply stable exclusive backing storage and a disjoint driver context of the declared size.
/// Output must be aligned, writable and outside both. Keep all regions fixed and exclusive
/// through detach and deinit. Initialize each partition once using the matching configuration.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_device_bind(
    arena: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaDeviceConfig,
    io: OpenIec61850ArenaServerIo,
    out: *mut OpenIec61850ArenaDeviceBinding,
) -> i32 {
    crate::abi_support::boundary(|| {
        let required = plan(config)?;
        if !valid_byte_range(arena.cast(), length)
            || !arena.addr().is_multiple_of(required.arena.alignment)
            || io.receive.is_none()
            || io.transmit.is_none()
            || io.context.is_null() != (config.context_bytes == 0)
            || !valid_byte_range(io.context.cast(), config.context_bytes)
            || ranges_overlap(
                arena.cast(),
                length,
                io.context.cast(),
                config.context_bytes,
            )
            || !output(arena, length, out)
            || !output(io.context, config.context_bytes, out)
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        if length < required.arena.bytes {
            return Err(OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
        }
        let buffered_octets = charge(config, length)?;
        let binding = OpenIec61850ArenaDeviceBinding {
            member: OpenIec61850ArenaServerGroupMember {
                arena,
                length: required.server_bytes,
                io,
                context_bytes: config.context_bytes,
                buffered_octets,
            },
            model: unsafe { arena.byte_add(required.model_offset) },
            model_bytes: required.model_bytes,
        };
        unsafe { out.write(binding) };
        Ok(())
    })
}
