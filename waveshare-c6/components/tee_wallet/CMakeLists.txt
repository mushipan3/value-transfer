cmake_minimum_required(VERSION 3.22)

idf_build_get_property(esp_tee_build ESP_TEE_BUILD)

set(srcs)
set(include_dirs include)
set(priv_requires)

if(esp_tee_build)
    list(APPEND srcs "tee_wallet.c")
    list(APPEND priv_requires main)   # TEE subproject: main provides TEE core headers
else()
    list(APPEND srcs "ree_wallet_proxy.c")
    list(APPEND priv_requires esp_tee tee_sec_storage)
endif()

idf_component_register(SRCS ${srcs}
                       INCLUDE_DIRS ${include_dirs}
                       PRIV_REQUIRES ${priv_requires})
