cmake_minimum_required(VERSION 3.20)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(OpenIEC61850Driver VERSION 0.0.1 LANGUAGES C)
endif()
include(GNUInstallDirs)
option(OPENIEC61850_DRIVER_TESTS "Build portable driver tests" OFF)
add_library(openiec61850_driver STATIC src/openiec61850_driver.c)
add_library(OpenIEC61850::Driver ALIAS openiec61850_driver)
set_target_properties(openiec61850_driver PROPERTIES EXPORT_NAME Driver)
target_compile_features(openiec61850_driver PUBLIC c_std_11)
target_include_directories(openiec61850_driver PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
if(MSVC)
  target_compile_options(openiec61850_driver PRIVATE /W4 /WX)
else()
  target_compile_options(openiec61850_driver PRIVATE -Wall -Wextra -Werror -Wconversion -pedantic)
endif()
install(TARGETS openiec61850_driver EXPORT OpenIEC61850DriverTargets
  ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}")
install(FILES include/openiec61850_driver.h DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}")
install(EXPORT OpenIEC61850DriverTargets NAMESPACE OpenIEC61850::
  DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/OpenIEC61850Driver")
include(CMakePackageConfigHelpers)
configure_package_config_file(cmake/OpenIEC61850DriverConfig.cmake.in
  "${CMAKE_CURRENT_BINARY_DIR}/OpenIEC61850DriverConfig.cmake"
  INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/OpenIEC61850Driver")
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/OpenIEC61850DriverConfig.cmake"
  DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/OpenIEC61850Driver")
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  install(FILES ../LICENSE-MIT ../LICENSE-APACHE
    DESTINATION "${CMAKE_INSTALL_DATADIR}/licenses/openiec61850")
endif()
if(OPENIEC61850_DRIVER_TESTS)
  enable_testing()
  add_executable(driver_test tests/driver_test.c)
  target_link_libraries(driver_test PRIVATE OpenIEC61850::Driver)
  if(MSVC)
    target_compile_options(driver_test PRIVATE /W4 /WX /UNDEBUG)
  else()
    target_compile_options(driver_test PRIVATE -Wall -Wextra -Werror -Wconversion -pedantic -UNDEBUG)
  endif()
  add_test(NAME portable_driver COMMAND driver_test)
endif()
