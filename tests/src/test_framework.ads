--  SPDX-License-Identifier: 0BSD

--  Minimal assertion and test-suite reporting helper for Posix_Utils tests.
package Test_Framework is

   procedure Begin_Suite (Name : String);

   procedure Assert (Condition : Boolean; Message : String);
   procedure Assert_Equal (Expected : Integer; Actual : Integer; Message : String);
   procedure Assert_Equal (Expected : String; Actual : String; Message : String);

   procedure Pass_Test (Name : String);
   procedure Fail_Test (Name : String; Reason : String);

   function Total_Passed return Natural;
   function Total_Failed return Natural;
   function Report_And_Get_Exit_Code return Integer;

end Test_Framework;
