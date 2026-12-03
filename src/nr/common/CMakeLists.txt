add_library(nr-security STATIC security/key_derivation.cpp security/security_context.cpp)
target_link_libraries(nr-security PRIVATE common-crypto)
target_compile_options(nr-security PRIVATE -Wall -Wextra -pedantic)

add_library(nr-pdcp STATIC pdcp/codec.cpp pdcp/tx.cpp pdcp/rx.cpp)
target_link_libraries(nr-pdcp PUBLIC nr-security)
target_compile_options(nr-pdcp PRIVATE -Wall -Wextra -pedantic)
