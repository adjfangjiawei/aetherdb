add_library(aether_common_obj OBJECT
  aligned_buffer.cpp
  arena.cpp
  bit_stream.cpp
  clock.cpp
  crc32c.cpp
  decimal128.cpp
  dictionary_codec.cpp
  fault_injection.cpp
  fs.cpp
  hashes.cpp
  intrusive_containers.cpp
  logger.cpp
  lz4_codec.cpp
  order_preserving_encoder.cpp
  prng.cpp
  rle_delta_codec.cpp
  sha256.cpp
  slab_allocator.cpp
  slice.cpp
  status.cpp
  temporal.cpp
  thread_pool.cpp
  uuid.cpp
  varint.cpp
)

target_include_directories(aether_common_obj
  PUBLIC
    "${PROJECT_SOURCE_DIR}/include"
)

target_link_libraries(aether_common_obj
  PUBLIC
    Threads::Threads
)

add_library(aether_common STATIC
  $<TARGET_OBJECTS:aether_common_obj>
)

target_include_directories(aether_common
  PUBLIC
    "${PROJECT_SOURCE_DIR}/include"
)

target_link_libraries(aether_common
  PUBLIC
    Threads::Threads
)
