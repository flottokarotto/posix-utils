--  SPDX-License-Identifier: 0BSD

with Ada.Text_IO;

package body Test_Framework is

   Passed_Count : Natural := 0;
   Failed_Count : Natural := 0;

   procedure Begin_Suite (Name : String) is
   begin
      Ada.Text_IO.Put_Line ("=== " & Name & " ===");
   end Begin_Suite;

   procedure Assert (Condition : Boolean; Message : String) is
   begin
      if not Condition then
         raise Program_Error with "Assertion failed: " & Message;
      end if;
   end Assert;

   procedure Assert_Equal (Expected : Integer; Actual : Integer; Message : String) is
   begin
      if Expected /= Actual then
         raise Program_Error
           with "Assertion failed (" & Message & "): expected" &
           Integer'Image (Expected) & ", got" & Integer'Image (Actual);
      end if;
   end Assert_Equal;

   procedure Assert_Equal (Expected : String; Actual : String; Message : String) is
   begin
      if Expected /= Actual then
         raise Program_Error
           with "Assertion failed (" & Message & "): expected '" &
           Expected & "', got '" & Actual & "'";
      end if;
   end Assert_Equal;

   procedure Pass_Test (Name : String) is
   begin
      Passed_Count := Passed_Count + 1;
      Ada.Text_IO.Put_Line ("  [PASS] " & Name);
   end Pass_Test;

   procedure Fail_Test (Name : String; Reason : String) is
   begin
      Failed_Count := Failed_Count + 1;
      Ada.Text_IO.Put_Line ("  [FAIL] " & Name & " -> " & Reason);
   end Fail_Test;

   function Total_Passed return Natural is
   begin
      return Passed_Count;
   end Total_Passed;

   function Total_Failed return Natural is
   begin
      return Failed_Count;
   end Total_Failed;

   function Report_And_Get_Exit_Code return Integer is
   begin
      Ada.Text_IO.New_Line;
      Ada.Text_IO.Put_Line
        ("Summary:" & Natural'Image (Passed_Count) & " passed," &
         Natural'Image (Failed_Count) & " failed.");
      if Failed_Count = 0 then
         return 0;
      else
         return 1;
      end if;
   end Report_And_Get_Exit_Code;

end Test_Framework;
