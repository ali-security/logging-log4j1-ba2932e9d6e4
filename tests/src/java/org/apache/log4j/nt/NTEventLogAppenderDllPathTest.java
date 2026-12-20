/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.apache.log4j.nt;

import java.io.File;
import java.util.StringTokenizer;
import java.util.Vector;

import junit.framework.Test;
import junit.framework.TestCase;
import junit.framework.TestSuite;

/**
 * Regression test for sonatype-2010-0053 (DLL preloading) that runs on any OS.
 *
 * <p>Loading the NTEventLogAppender DLL by name searches the current directory
 * and the PATH, so a DLL planted there by an attacker gets loaded. When
 * <code>log4j.nteventlog.dll.path</code> holds the absolute path of an
 * existing file, the appender must load that file with
 * {@link System#load(String)} and skip the library path search altogether.
 *
 * <p>The property is pointed at the native library of the running JVM, which
 * is already mapped into the process, so loading it again runs no native code.
 * No NTEventLogAppender library exists on the library path of a non-Windows
 * test machine, so class initialization only succeeds when the configured
 * absolute path is used instead of the search.
 *
 * <p>With the class initialized, {@link NTEventLogAppenderTest} runs in the
 * same JVM, so its checks of the property handling run on every OS.
 */
public class NTEventLogAppenderDllPathTest extends TestCase {

  private static final String APPENDER_CLASS =
      "org.apache.log4j.nt.NTEventLogAppender";

  public NTEventLogAppenderDllPathTest(final String name) {
    super(name);
  }

  public static Test suite() {
    TestSuite suite = new TestSuite();
    suite.addTest(new NTEventLogAppenderDllPathTest(
        "testConfiguredAbsolutePathLoadedWithoutLibraryPathSearch"));
    suite.addTest(new TestSuite(NTEventLogAppenderTest.class));
    return suite;
  }

  /**
   * The appender class must initialize by loading the library at the
   * configured absolute path, without searching the library path.
   */
  public void testConfiguredAbsolutePathLoadedWithoutLibraryPathSearch()
      throws Exception {
    File library = findJvmLibrary();
    assertNotNull("native library of the running JVM not found", library);
    String original = System.getProperty(NTEventLogAppender.DLL_PATH_PROPERTY);
    System.setProperty(
        NTEventLogAppender.DLL_PATH_PROPERTY, library.getAbsolutePath());
    try {
      try {
        Class.forName(APPENDER_CLASS, true,
            NTEventLogAppenderDllPathTest.class.getClassLoader());
      } catch (UnsatisfiedLinkError e) {
        fail("NTEventLogAppender searched the library path instead of loading "
            + library.getAbsolutePath() + ": " + e);
      }
      assertEquals(library.getAbsolutePath(),
          NTEventLogAppender.resolveConfiguredDllPath());
    } finally {
      if (original != null) {
        System.setProperty(NTEventLogAppender.DLL_PATH_PROPERTY, original);
      } else {
        System.clearProperty(NTEventLogAppender.DLL_PATH_PROPERTY);
      }
    }
  }

  /**
   * Finds the native library of the running JVM (libjvm.so, jvm.dll or
   * libjvm.dylib) in the JVM's boot library directories.
   */
  private static File findJvmLibrary() {
    String libraryName = System.mapLibraryName("jvm");
    String vmName = System.getProperty("java.vm.name", "");
    String[] vmDirs;
    if (vmName.indexOf("Client") >= 0) {
      vmDirs = new String[] { "client", "server", "" };
    } else {
      vmDirs = new String[] { "server", "client", "" };
    }

    Vector baseDirs = new Vector();
    StringTokenizer tokens = new StringTokenizer(
        System.getProperty("sun.boot.library.path", ""), File.pathSeparator);
    while (tokens.hasMoreTokens()) {
      baseDirs.addElement(new File(tokens.nextToken()));
    }
    File javaHome = new File(System.getProperty("java.home"));
    baseDirs.addElement(new File(javaHome, "lib"));
    baseDirs.addElement(new File(javaHome, "bin"));

    for (int i = 0; i < baseDirs.size(); i++) {
      File baseDir = (File) baseDirs.elementAt(i);
      for (int j = 0; j < vmDirs.length; j++) {
        File dir = vmDirs[j].length() == 0
            ? baseDir : new File(baseDir, vmDirs[j]);
        File library = new File(dir, libraryName);
        if (library.isFile()) {
          return library.getAbsoluteFile();
        }
      }
    }
    return null;
  }
}
