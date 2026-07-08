COMPATIBLE_MACHINE:stm32mp1 = "stm32mp1"

# Replace meta-arm's generic tadevkit with ST's optee-os-stm32mp
DEPENDS:remove:stm32mp1 = "optee-os-tadevkit"
DEPENDS:append:stm32mp1 = " optee-os-stm32mp"
