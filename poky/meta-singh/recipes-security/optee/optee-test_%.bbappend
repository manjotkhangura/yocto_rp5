COMPATIBLE_MACHINE:stm32mp1 = "stm32mp1"

# Replace meta-arm's generic tadevkit with ST's optee-os-stm32mp which
# installs the TA dev kit to the same path (optee/export-user_ta)
DEPENDS:remove:stm32mp1 = "optee-os-tadevkit"
DEPENDS:append:stm32mp1 = " optee-os-stm32mp"
