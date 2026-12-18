--  SPDX-License-Identifier: 0BSD

with Interfaces;

--  Linux sysinfo(2) and /proc/meminfo readers (without implicit background worker tasks).
package Posix_Utils.System_Info is

   System_Info_Error : exception;

   type Load_Averages is record
      Load_1m  : Float := 0.0;
      Load_5m  : Float := 0.0;
      Load_15m : Float := 0.0;
   end record;

   type Sys_Info is record
      Uptime_Seconds    : Interfaces.Integer_64 := 0;
      Loads             : Load_Averages;
      Total_RAM_Bytes   : Interfaces.Unsigned_64 := 0;
      Free_RAM_Bytes    : Interfaces.Unsigned_64 := 0;
      Shared_RAM_Bytes  : Interfaces.Unsigned_64 := 0;
      Buffer_RAM_Bytes  : Interfaces.Unsigned_64 := 0;
      Total_Swap_Bytes  : Interfaces.Unsigned_64 := 0;
      Free_Swap_Bytes   : Interfaces.Unsigned_64 := 0;
      Process_Count     : Natural := 0;
   end record;

   type Mem_Info is record
      Total_Bytes       : Interfaces.Unsigned_64 := 0;
      Free_Bytes        : Interfaces.Unsigned_64 := 0;
      Available_Bytes   : Interfaces.Unsigned_64 := 0;
      Buffers_Bytes     : Interfaces.Unsigned_64 := 0;
      Cached_Bytes      : Interfaces.Unsigned_64 := 0;
      Available_Percent : Natural range 0 .. 100 := 0;
   end record;

   function Get_Sys_Info return Sys_Info;
   function Get_Mem_Info (Path : String := "/proc/meminfo") return Mem_Info;

end Posix_Utils.System_Info;
