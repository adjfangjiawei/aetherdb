add_library(aether_wal_obj OBJECT
  wal_record.cpp
  wal_segment.cpp
  group_commit.cpp
  wal_manager.cpp
  recovery_applier.cpp
  checkpoint_manager.cpp
  aries_recovery.cpp
  wal_inspector.cpp
)

target_include_directories(aether_wal_obj
  PUBLIC
    "${PROJECT_SOURCE_DIR}/include"
)

target_link_libraries(aether_wal_obj
  PUBLIC
    aether_common
    Threads::Threads
)

add_library(aether_wal STATIC
  $<TARGET_OBJECTS:aether_wal_obj>
)

target_include_directories(aether_wal
  PUBLIC
    "${PROJECT_SOURCE_DIR}/include"
)

target_link_libraries(aether_wal
  PUBLIC
    aether_common
    Threads::Threads
)
