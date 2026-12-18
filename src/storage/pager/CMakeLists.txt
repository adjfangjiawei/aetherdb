add_library(aether_pager_obj OBJECT
  page.cpp
)

target_include_directories(aether_pager_obj
  PUBLIC
    "${PROJECT_SOURCE_DIR}/include"
)

target_link_libraries(aether_pager_obj
  PUBLIC
    aether_common
    aether_wal
    Threads::Threads
)

add_library(aether_pager STATIC
  $<TARGET_OBJECTS:aether_pager_obj>
)

target_include_directories(aether_pager
  PUBLIC
    "${PROJECT_SOURCE_DIR}/include"
)

target_link_libraries(aether_pager
  PUBLIC
    aether_common
    aether_wal
    Threads::Threads
)
