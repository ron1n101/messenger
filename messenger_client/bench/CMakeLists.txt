# Performance measurements for the thesis (crypto core only, no Qt needed).
# Build in Release for meaningful numbers:
#   cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release && cmake --build build-release --target protocol_bench
add_executable(protocol_bench protocol_bench.cpp)
target_link_libraries(protocol_bench PRIVATE crypto_core)
